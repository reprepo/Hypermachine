//! VirtIO 2D GPU device (`virtio-gpu`, device ID 16, Slot 2, IRQ 3) with shared framebuffer output.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::{
    GuestMemory, ReadCappedError, VirtQueue, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_ID_GPU,
};

// Control command types (VirtIO 1.2 Section 5.7.6.7)
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
pub const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
pub const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;

// Response types
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Control header flags
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

// Pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
pub const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 68;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM_ALT: u32 = 134;

const CTRL_HDR_SIZE: usize = 24;
const MAX_SCANOUTS: usize = 16;
const MAX_RESOURCE_DIM: u32 = 8192;
const MAX_BACKING_ENTRIES: usize = 16384;
/// Maximum readable command length on VirtIO-GPU controlq / cursorq (4 MiB).
pub const MAX_GPU_CMD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of concurrently allocated 2D GPU resources.
pub const MAX_GPU_RESOURCES: usize = 256;
/// Maximum total pixel buffer memory across all 2D GPU resources (256 MiB).
pub const MAX_GPU_TOTAL_BYTES: usize = 256 * 1024 * 1024;

const CONTROLQ: usize = 0;
const CURSORQ: usize = 1;

/// 2D rectangle used in VirtIO-GPU commands and snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Shared host-readable framebuffer published by [`VirtioGpu`] for `vm-ui`.
#[derive(Debug, Clone)]
pub struct GpuFramebufferState {
    pub width: u32,
    pub height: u32,
    /// Pixels in `0x00RRGGBB` format (`softbuffer` native 32-bit format).
    pub pixels: Vec<u32>,
    /// Set to `true` on every scanout flush; UI clears after presenting.
    pub dirty: bool,
    /// Monotonically increasing frame counter incremented on every flush.
    pub generation: u64,
}

impl GpuFramebufferState {
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![0u32; len],
            dirty: false,
            generation: 0,
        }
    }

    /// Securely wipes all framebuffer pixels to black and marks the frame dirty.
    pub fn zeroize_pixels(&mut self) {
        self.pixels.zeroize();
        self.dirty = true;
        self.generation = self.generation.wrapping_add(1);
    }
}

impl Drop for GpuFramebufferState {
    fn drop(&mut self) {
        self.pixels.zeroize();
    }
}

/// Serializable state of a single 2D GPU resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuResourceSnapshot {
    pub resource_id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub backing: Vec<(u64, u32)>,
    pub pixels: Vec<u8>,
}

/// Serializable live snapshot of [`VirtioGpu`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioGpuSnapshot {
    pub width: u32,
    pub height: u32,
    pub events_read: u32,
    pub scanout_resource_id: Option<u32>,
    pub scanout_rect: GpuRect,
    pub resources: Vec<GpuResourceSnapshot>,
}

struct GpuResource {
    format: u32,
    width: u32,
    height: u32,
    backing: Vec<(u64, u32)>,
    pixels: Vec<u8>,
}

/// VirtIO 2D framebuffer GPU device (`virtio-gpu`).
pub struct VirtioGpu {
    width: u32,
    height: u32,
    events_read: u32,
    scanout_resource_id: Option<u32>,
    scanout_rect: GpuRect,
    resources: BTreeMap<u32, GpuResource>,
    total_resource_bytes: usize,
    framebuffer: Arc<Mutex<GpuFramebufferState>>,
}

impl VirtioGpu {
    /// Creates a new 2D `VirtioGpu` with the given scanout resolution (e.g. `1024x768`).
    pub fn new(width: u32, height: u32) -> Self {
        let fb = Arc::new(Mutex::new(GpuFramebufferState::new(width, height)));
        Self::with_framebuffer(width, height, fb)
    }

    /// Creates a new 2D `VirtioGpu` sharing an existing [`GpuFramebufferState`] handle.
    pub fn with_framebuffer(
        width: u32,
        height: u32,
        framebuffer: Arc<Mutex<GpuFramebufferState>>,
    ) -> Self {
        Self {
            width,
            height,
            events_read: 0,
            scanout_resource_id: None,
            scanout_rect: GpuRect {
                x: 0,
                y: 0,
                width,
                height,
            },
            resources: BTreeMap::new(),
            total_resource_bytes: 0,
            framebuffer,
        }
    }

    /// Returns a cloned handle to the shared framebuffer for rendering in `vm-ui`.
    pub fn framebuffer(&self) -> Arc<Mutex<GpuFramebufferState>> {
        Arc::clone(&self.framebuffer)
    }

    /// Securely wipes all 2D GPU resource pixel buffers and the shared framebuffer.
    pub fn zeroize_all(&mut self) {
        for res in self.resources.values_mut() {
            res.pixels.zeroize();
            res.backing.clear();
        }
        self.resources.clear();
        self.total_resource_bytes = 0;
        self.scanout_resource_id = None;
        let mut fb = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        fb.zeroize_pixels();
    }

    /// Captures all 2D GPU resources and scanout metadata for a live snapshot.
    pub fn snapshot(&self) -> VirtioGpuSnapshot {
        let resources = self
            .resources
            .iter()
            .map(|(&resource_id, r)| GpuResourceSnapshot {
                resource_id,
                format: r.format,
                width: r.width,
                height: r.height,
                backing: r.backing.clone(),
                pixels: r.pixels.clone(),
            })
            .collect();
        VirtioGpuSnapshot {
            width: self.width,
            height: self.height,
            events_read: self.events_read,
            scanout_resource_id: self.scanout_resource_id,
            scanout_rect: self.scanout_rect,
            resources,
        }
    }

    /// Restores 2D GPU resources and scanout state from a snapshot and refreshes the framebuffer.
    pub fn restore(&mut self, snap: &VirtioGpuSnapshot) {
        self.width = snap.width;
        self.height = snap.height;
        self.events_read = snap.events_read;
        self.scanout_resource_id = snap.scanout_resource_id;
        self.scanout_rect = snap.scanout_rect;
        self.resources.clear();
        self.total_resource_bytes = 0;
        for r in &snap.resources {
            self.total_resource_bytes = self.total_resource_bytes.saturating_add(r.pixels.len());
            self.resources.insert(
                r.resource_id,
                GpuResource {
                    format: r.format,
                    width: r.width,
                    height: r.height,
                    backing: r.backing.clone(),
                    pixels: r.pixels.clone(),
                },
            );
        }
        if let Some(res_id) = self.scanout_resource_id {
            self.publish_scanout(res_id);
        }
    }

    fn publish_scanout(&self, resource_id: u32) {
        let Some(res) = self.resources.get(&resource_id) else {
            return;
        };
        let out_w = res.width;
        let out_h = res.height;
        let total_pixels = (out_w as usize).saturating_mul(out_h as usize);
        let mut converted = Vec::with_capacity(total_pixels);

        for px in res.pixels.chunks_exact(4).take(total_pixels) {
            let rgb = match res.format {
                VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM | VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM => {
                    ((px[2] as u32) << 16) | ((px[1] as u32) << 8) | (px[0] as u32)
                }
                VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM | VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM => {
                    ((px[1] as u32) << 16) | ((px[2] as u32) << 8) | (px[3] as u32)
                }
                VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM
                | VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
                | VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM_ALT => {
                    ((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32)
                }
                _ => ((px[2] as u32) << 16) | ((px[1] as u32) << 8) | (px[0] as u32),
            };
            converted.push(rgb);
        }

        let mut fb = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        fb.width = out_w;
        fb.height = out_h;
        fb.pixels = converted;
        fb.dirty = true;
        fb.generation = fb.generation.wrapping_add(1);
    }

    fn handle_control_cmd(&mut self, req: &[u8], mem: &GuestMemory<'_>) -> Vec<u8> {
        if req.len() < CTRL_HDR_SIZE {
            return build_resp_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, 0, 0);
        }

        let cmd_type = read_le_u32(req, 0);
        let req_flags = read_le_u32(req, 4);
        let fence_id = read_le_u64(req, 8);
        let resp_flags = req_flags & VIRTIO_GPU_FLAG_FENCE;

        match cmd_type {
            VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                let mut resp = Vec::with_capacity(CTRL_HDR_SIZE + MAX_SCANOUTS * 24);
                resp.extend_from_slice(&build_resp_hdr(
                    VIRTIO_GPU_RESP_OK_DISPLAY_INFO,
                    resp_flags,
                    fence_id,
                ));
                // pmodes[0]: active display
                resp.extend_from_slice(&0u32.to_le_bytes()); // rect.x
                resp.extend_from_slice(&0u32.to_le_bytes()); // rect.y
                resp.extend_from_slice(&self.width.to_le_bytes());
                resp.extend_from_slice(&self.height.to_le_bytes());
                resp.extend_from_slice(&1u32.to_le_bytes()); // enabled = 1
                resp.extend_from_slice(&0u32.to_le_bytes()); // flags = 0
                // pmodes[1..16]: disabled
                resp.resize(CTRL_HDR_SIZE + MAX_SCANOUTS * 24, 0);
                resp
            }
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                if req.len() < 40 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let resource_id = read_le_u32(req, 24);
                let format = read_le_u32(req, 28);
                let width = read_le_u32(req, 32);
                let height = read_le_u32(req, 36);

                if resource_id == 0 || self.resources.contains_key(&resource_id) {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                }
                if width == 0
                    || height == 0
                    || width > MAX_RESOURCE_DIM
                    || height > MAX_RESOURCE_DIM
                {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        resp_flags,
                        fence_id,
                    );
                }
                let Some(byte_len) = (width as usize)
                    .checked_mul(height as usize)
                    .and_then(|p| p.checked_mul(4))
                else {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        resp_flags,
                        fence_id,
                    );
                };

                if self.resources.len() >= MAX_GPU_RESOURCES
                    || self
                        .total_resource_bytes
                        .checked_add(byte_len)
                        .map_or(true, |new_total| new_total > MAX_GPU_TOTAL_BYTES)
                {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        resp_flags,
                        fence_id,
                    );
                }

                self.resources.insert(
                    resource_id,
                    GpuResource {
                        format,
                        width,
                        height,
                        backing: Vec::new(),
                        pixels: vec![0u8; byte_len],
                    },
                );
                self.total_resource_bytes += byte_len;
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                if req.len() < 32 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let resource_id = read_le_u32(req, 24);
                let Some(removed) = self.resources.remove(&resource_id) else {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                };
                self.total_resource_bytes = self
                    .total_resource_bytes
                    .saturating_sub(removed.pixels.len());
                if self.scanout_resource_id == Some(resource_id) {
                    self.scanout_resource_id = None;
                }
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_SET_SCANOUT => {
                if req.len() < 48 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let rect = read_rect(req, 24);
                let scanout_id = read_le_u32(req, 40);
                let resource_id = read_le_u32(req, 44);

                if scanout_id != 0 {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID,
                        resp_flags,
                        fence_id,
                    );
                }
                if resource_id == 0 {
                    self.scanout_resource_id = None;
                    return build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id);
                }
                if !self.resources.contains_key(&resource_id) {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                }
                self.scanout_resource_id = Some(resource_id);
                self.scanout_rect = rect;
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                if req.len() < 48 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let resource_id = read_le_u32(req, 40);
                if !self.resources.contains_key(&resource_id) {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                }
                if self.scanout_resource_id == Some(resource_id) {
                    self.publish_scanout(resource_id);
                }
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                if req.len() < 56 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let rect = read_rect(req, 24);
                let offset = read_le_u64(req, 40);
                let resource_id = read_le_u32(req, 48);

                let Some(res) = self.resources.get_mut(&resource_id) else {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                };

                let x_end = rect.x.checked_add(rect.width);
                let y_end = rect.y.checked_add(rect.height);
                if x_end.map_or(true, |xe| xe > res.width)
                    || y_end.map_or(true, |ye| ye > res.height)
                {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        resp_flags,
                        fence_id,
                    );
                }

                let stride = (res.width as u64) * 4;
                let row_bytes = (rect.width as usize) * 4;
                for row in 0..rect.height {
                    let Some(src_off) = offset.checked_add((row as u64) * stride) else {
                        return build_resp_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                            resp_flags,
                            fence_id,
                        );
                    };
                    let dst_off =
                        (((rect.y + row) as usize) * (res.width as usize) + (rect.x as usize)) * 4;
                    if !read_from_backing(
                        mem,
                        &res.backing,
                        src_off,
                        &mut res.pixels[dst_off..dst_off + row_bytes],
                    ) {
                        return build_resp_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, resp_flags, fence_id);
                    }
                }
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                if req.len() < 32 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let resource_id = read_le_u32(req, 24);
                let nr_entries = read_le_u32(req, 28) as usize;
                if nr_entries > MAX_BACKING_ENTRIES || req.len() < 32 + nr_entries * 16 {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        resp_flags,
                        fence_id,
                    );
                }
                let Some(res) = self.resources.get_mut(&resource_id) else {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                };
                let mut entries = Vec::with_capacity(nr_entries);
                for i in 0..nr_entries {
                    let base = 32 + i * 16;
                    let addr = read_le_u64(req, base);
                    let length = read_le_u32(req, base + 8);
                    entries.push((addr, length));
                }
                res.backing = entries;
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING => {
                if req.len() < 32 {
                    return build_resp_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id);
                }
                let resource_id = read_le_u32(req, 24);
                let Some(res) = self.resources.get_mut(&resource_id) else {
                    return build_resp_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        resp_flags,
                        fence_id,
                    );
                };
                res.backing.clear();
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            VIRTIO_GPU_CMD_UPDATE_CURSOR | VIRTIO_GPU_CMD_MOVE_CURSOR => {
                build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id)
            }
            _ => build_resp_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, resp_flags, fence_id),
        }
    }
}

impl VirtioDevice for VirtioGpu {
    fn name(&self) -> &str {
        "virtio-gpu"
    }

    fn device_id(&self) -> u32 {
        VIRTIO_ID_GPU
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 16];
        cfg[0..4].copy_from_slice(&self.events_read.to_le_bytes());
        // events_clear (4..8) reads as 0
        cfg[8..12].copy_from_slice(&1u32.to_le_bytes()); // num_scanouts = 1
        cfg[12..16].copy_from_slice(&0u32.to_le_bytes()); // num_capsets = 0

        let off = offset as usize;
        for (i, dst) in data.iter_mut().enumerate() {
            *dst = cfg.get(off + i).copied().unwrap_or(0);
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        // Writing to events_clear (offset 4..8) clears matching bits in events_read.
        if offset == 4 && data.len() >= 4 {
            let clear_mask = u32::from_le_bytes(data[0..4].try_into().unwrap());
            self.events_read &= !clear_mask;
        }
    }

    fn reset(&mut self) {
        self.events_read = 0;
        self.scanout_resource_id = None;
        self.resources.clear();
        self.total_resource_bytes = 0;
    }

    fn process_queues(
        &mut self,
        queues: &mut [VirtQueue],
        mem: &mut GuestMemory<'_>,
    ) -> (bool, bool) {
        let mut used_notify = false;

        // Queue 0: controlq
        if let Some(ctrl_q) = queues.get_mut(CONTROLQ) {
            while let Some(chain) = ctrl_q.pop_chain(mem) {
                let resp = match chain.read_all_capped(mem, MAX_GPU_CMD_BYTES) {
                    Ok(req) => self.handle_control_cmd(&req, mem),
                    Err(ReadCappedError::TooLarge) => {
                        build_resp_hdr(VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY, 0, 0)
                    }
                    Err(ReadCappedError::MemoryFault) => {
                        build_resp_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, 0, 0)
                    }
                };
                let written = chain.write_all(mem, &resp).unwrap_or(0);
                ctrl_q.push_used(mem, chain.head_index, written as u32);
                used_notify = true;
            }
        }

        // Queue 1: cursorq (acknowledge any cursor updates cleanly)
        if let Some(cursor_q) = queues.get_mut(CURSORQ) {
            while let Some(chain) = cursor_q.pop_chain(mem) {
                let resp = match chain.read_all_capped(mem, MAX_GPU_CMD_BYTES) {
                    Ok(req) if req.len() >= CTRL_HDR_SIZE => {
                        let flags = read_le_u32(&req, 4) & VIRTIO_GPU_FLAG_FENCE;
                        let fence_id = read_le_u64(&req, 8);
                        build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id)
                    }
                    Err(ReadCappedError::TooLarge) => {
                        build_resp_hdr(VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY, 0, 0)
                    }
                    _ => build_resp_hdr(VIRTIO_GPU_RESP_OK_NODATA, 0, 0),
                };
                let written = if chain.total_writable_len() > 0 {
                    chain.write_all(mem, &resp).unwrap_or(0)
                } else {
                    0
                };
                cursor_q.push_used(mem, chain.head_index, written as u32);
                used_notify = true;
            }
        }

        (used_notify, false)
    }
}

fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn read_rect(buf: &[u8], off: usize) -> GpuRect {
    GpuRect {
        x: read_le_u32(buf, off),
        y: read_le_u32(buf, off + 4),
        width: read_le_u32(buf, off + 8),
        height: read_le_u32(buf, off + 12),
    }
}

fn build_resp_hdr(resp_type: u32, flags: u32, fence_id: u64) -> Vec<u8> {
    let mut hdr = vec![0u8; CTRL_HDR_SIZE];
    hdr[0..4].copy_from_slice(&resp_type.to_le_bytes());
    hdr[4..8].copy_from_slice(&flags.to_le_bytes());
    hdr[8..16].copy_from_slice(&fence_id.to_le_bytes());
    hdr
}

fn read_from_backing(
    mem: &GuestMemory<'_>,
    backing: &[(u64, u32)],
    offset: u64,
    dst: &mut [u8],
) -> bool {
    if dst.is_empty() {
        return true;
    }
    let mut pos = 0u64;
    let mut copied = 0usize;
    for &(addr, len) in backing {
        let seg_len = len as u64;
        let seg_end = pos.saturating_add(seg_len);
        if seg_end <= offset {
            pos = seg_end;
            continue;
        }
        let start_in_seg = offset.saturating_sub(pos);
        let avail = (seg_len - start_in_seg) as usize;
        let to_copy = avail.min(dst.len() - copied);
        let Some(src_gpa) = addr.checked_add(start_in_seg) else {
            return false;
        };
        if mem
            .read_bytes(src_gpa, &mut dst[copied..copied + to_copy])
            .is_none()
        {
            return false;
        }
        copied += to_copy;
        pos = seg_end;
        if copied == dst.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use crate::virtio::{VirtioMmio, REG_QUEUE_NOTIFY, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use rv64_core::MmioDevice;

    fn send_gpu_cmd(
        mmio: &mut VirtioMmio<VirtioGpu>,
        q: &mut TestQueue,
        dram: &mut [u8],
        req: &[u8],
        resp_cap: usize,
    ) -> Vec<u8> {
        let req_gpa = TEST_DRAM_BASE + 0x4000;
        let resp_gpa = TEST_DRAM_BASE + 0x5000;
        {
            let mut mem = GuestMemory::new(dram, TEST_DRAM_BASE);
            mem.write_bytes(req_gpa, req).unwrap();
            mem.write_bytes(resp_gpa, &vec![0u8; resp_cap]).unwrap();
        }
        q.write_desc(dram, 0, req_gpa, req.len() as u32, VRING_DESC_F_NEXT, 1);
        q.write_desc(dram, 1, resp_gpa, resp_cap as u32, VRING_DESC_F_WRITE, 0);
        q.push_avail(dram, 0);
        mmio.write(REG_QUEUE_NOTIFY, 4, 0);
        assert!(mmio.poll(dram, TEST_DRAM_BASE));

        let (_, written) = q.pop_used(dram).expect("expected GPU controlq completion");
        let off = (resp_gpa - TEST_DRAM_BASE) as usize;
        dram[off..off + written as usize].to_vec()
    }

    fn ctrl_hdr(cmd: u32, fence: u64) -> Vec<u8> {
        let mut h = vec![0u8; CTRL_HDR_SIZE];
        h[0..4].copy_from_slice(&cmd.to_le_bytes());
        h[4..8].copy_from_slice(&VIRTIO_GPU_FLAG_FENCE.to_le_bytes());
        h[8..16].copy_from_slice(&fence.to_le_bytes());
        h
    }

    #[test]
    fn virtio_gpu_2d_pipeline_and_snapshot() {
        let gpu = VirtioGpu::new(4, 2);
        let fb_handle = gpu.framebuffer();
        let mut mmio = VirtioMmio::new(gpu);
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);
        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        // 1. GET_DISPLAY_INFO
        let resp = send_gpu_cmd(
            &mut mmio,
            &mut q,
            &mut dram,
            &ctrl_hdr(VIRTIO_GPU_CMD_GET_DISPLAY_INFO, 1),
            512,
        );
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_DISPLAY_INFO);
        assert_eq!(read_le_u64(&resp, 8), 1); // echoed fence_id
        assert_eq!(read_le_u32(&resp, 32), 4); // width
        assert_eq!(read_le_u32(&resp, 36), 2); // height
        assert_eq!(read_le_u32(&resp, 40), 1); // enabled

        // 2. RESOURCE_CREATE_2D (id=7, 4x2, B8G8R8X8_UNORM)
        let mut create = ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 2);
        create.extend_from_slice(&7u32.to_le_bytes());
        create.extend_from_slice(&VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM.to_le_bytes());
        create.extend_from_slice(&4u32.to_le_bytes());
        create.extend_from_slice(&2u32.to_le_bytes());
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &create, 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 3. RESOURCE_ATTACH_BACKING (2 scatter-gather segments of 16 bytes each = 32 bytes = 4*2*4)
        let seg0_gpa = TEST_DRAM_BASE + 0x8000;
        let seg1_gpa = TEST_DRAM_BASE + 0x9000;
        // Row 0: pure Red (B=0, G=0, R=0xFF, X=0) x 4
        // Row 1: pure Green (B=0, G=0xFF, R=0, X=0) x 2, pure Blue (B=0xFF, G=0, R=0, X=0) x 2
        let row0: [u8; 16] = [
            0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00,
            0xFF, 0x00,
        ];
        let row1: [u8; 16] = [
            0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00,
            0x00, 0x00,
        ];
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_bytes(seg0_gpa, &row0).unwrap();
            mem.write_bytes(seg1_gpa, &row1).unwrap();
        }
        let mut attach = ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, 3);
        attach.extend_from_slice(&7u32.to_le_bytes()); // resource_id
        attach.extend_from_slice(&2u32.to_le_bytes()); // nr_entries
        attach.extend_from_slice(&seg0_gpa.to_le_bytes());
        attach.extend_from_slice(&16u32.to_le_bytes());
        attach.extend_from_slice(&0u32.to_le_bytes());
        attach.extend_from_slice(&seg1_gpa.to_le_bytes());
        attach.extend_from_slice(&16u32.to_le_bytes());
        attach.extend_from_slice(&0u32.to_le_bytes());
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &attach, 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 4. TRANSFER_TO_HOST_2D (full 4x2 rect)
        let mut xfer = ctrl_hdr(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, 4);
        xfer.extend_from_slice(&0u32.to_le_bytes()); // x
        xfer.extend_from_slice(&0u32.to_le_bytes()); // y
        xfer.extend_from_slice(&4u32.to_le_bytes()); // width
        xfer.extend_from_slice(&2u32.to_le_bytes()); // height
        xfer.extend_from_slice(&0u64.to_le_bytes()); // offset
        xfer.extend_from_slice(&7u32.to_le_bytes()); // resource_id
        xfer.extend_from_slice(&0u32.to_le_bytes()); // padding
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &xfer, 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 5. SET_SCANOUT (scanout 0 -> resource 7)
        let mut scanout = ctrl_hdr(VIRTIO_GPU_CMD_SET_SCANOUT, 5);
        scanout.extend_from_slice(&0u32.to_le_bytes());
        scanout.extend_from_slice(&0u32.to_le_bytes());
        scanout.extend_from_slice(&4u32.to_le_bytes());
        scanout.extend_from_slice(&2u32.to_le_bytes());
        scanout.extend_from_slice(&0u32.to_le_bytes()); // scanout_id
        scanout.extend_from_slice(&7u32.to_le_bytes()); // resource_id
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &scanout, 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 6. RESOURCE_FLUSH -> converts pixels to 0x00RRGGBB in shared framebuffer
        let mut flush = ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 6);
        flush.extend_from_slice(&0u32.to_le_bytes());
        flush.extend_from_slice(&0u32.to_le_bytes());
        flush.extend_from_slice(&4u32.to_le_bytes());
        flush.extend_from_slice(&2u32.to_le_bytes());
        flush.extend_from_slice(&7u32.to_le_bytes());
        flush.extend_from_slice(&0u32.to_le_bytes());
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &flush, 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        {
            let fb = fb_handle.lock().unwrap();
            assert_eq!(fb.width, 4);
            assert_eq!(fb.height, 2);
            assert!(fb.dirty);
            assert_eq!(fb.generation, 1);
            assert_eq!(
                fb.pixels,
                vec![
                    0x00FF_0000,
                    0x00FF_0000,
                    0x00FF_0000,
                    0x00FF_0000,
                    0x0000_FF00,
                    0x0000_FF00,
                    0x0000_00FF,
                    0x0000_00FF,
                ]
            );
        }

        // 7. Unknown command returns ERR_UNSPEC cleanly without panicking.
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &ctrl_hdr(0x9999, 7), 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_ERR_UNSPEC);

        // 8. Snapshot & restore preserves pixels and refreshes framebuffer.
        let snap = mmio.device().snapshot();
        let mut restored_gpu = VirtioGpu::new(4, 2);
        restored_gpu.restore(&snap);
        let restored_fb = restored_gpu.framebuffer();
        assert_eq!(restored_fb.lock().unwrap().pixels[0], 0x00FF_0000);
        assert_eq!(restored_fb.lock().unwrap().pixels[7], 0x0000_00FF);
    }

    #[test]
    fn virtio_gpu_enforces_cmd_size_and_resource_limits() {
        let mut mmio = VirtioMmio::new(VirtioGpu::new(64, 64));
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);
        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        // 1. Oversized controlq command (> 4 MiB) -> ERR_OUT_OF_MEMORY without OOM.
        let resp_gpa = TEST_DRAM_BASE + 0x5000;
        q.write_desc(
            &mut dram,
            0,
            TEST_DRAM_BASE + 0x4000,
            0x8000_0000,
            VRING_DESC_F_NEXT,
            1,
        );
        q.write_desc(&mut dram, 1, resp_gpa, 64, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 0);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (_, written) = q.pop_used(&mut dram).unwrap();
        assert_eq!(written as usize, CTRL_HDR_SIZE);
        let off = (resp_gpa - TEST_DRAM_BASE) as usize;
        assert_eq!(
            read_le_u32(&dram[off..off + CTRL_HDR_SIZE], 0),
            VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY
        );

        let make_create = |id: u32, w: u32, h: u32| -> Vec<u8> {
            let mut cmd = ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, id as u64);
            cmd.extend_from_slice(&id.to_le_bytes());
            cmd.extend_from_slice(&VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM.to_le_bytes());
            cmd.extend_from_slice(&w.to_le_bytes());
            cmd.extend_from_slice(&h.to_le_bytes());
            cmd
        };
        let make_unref = |id: u32| -> Vec<u8> {
            let mut cmd = ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_UNREF, id as u64);
            cmd.extend_from_slice(&id.to_le_bytes());
            cmd.extend_from_slice(&0u32.to_le_bytes());
            cmd
        };

        // 2. Enforce MAX_GPU_TOTAL_BYTES (256 MiB): four 4096x4096 (64 MiB each) succeed,
        //    5th fails with ERR_OUT_OF_MEMORY, and unreffing one frees budget for a new one.
        for id in 1..=4 {
            let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_create(id, 4096, 4096), 64);
            assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        }
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_create(5, 4096, 4096), 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY);

        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_unref(4), 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_create(5, 4096, 4096), 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // Clean up large resources before testing count cap.
        for id in [1, 2, 3, 5] {
            let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_unref(id), 64);
            assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        }

        // 3. Enforce MAX_GPU_RESOURCES (256): 256 tiny resources succeed, 257th fails.
        for id in 1..=(MAX_GPU_RESOURCES as u32) {
            let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_create(id, 1, 1), 64);
            assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        }
        let resp = send_gpu_cmd(
            &mut mmio,
            &mut q,
            &mut dram,
            &make_create(MAX_GPU_RESOURCES as u32 + 1, 1, 1),
            64,
        );
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY);

        // Unreffing one allows creating another.
        let resp = send_gpu_cmd(&mut mmio, &mut q, &mut dram, &make_unref(1), 64);
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        let resp = send_gpu_cmd(
            &mut mmio,
            &mut q,
            &mut dram,
            &make_create(MAX_GPU_RESOURCES as u32 + 1, 1, 1),
            64,
        );
        assert_eq!(read_le_u32(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
    }
}
