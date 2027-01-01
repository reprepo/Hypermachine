//! Lightweight, non-blocking stereo S16LE PCM audio sink for in-process Libretro cores.
//!
//! - Linux: dynamically loads `libpulse-simple.so.0` (`pa_simple_new`/`pa_simple_write`/`pa_simple_free`)
//!   on a dedicated playback thread with a bounded ring buffer so emulation never stalls.
//! - Windows: dynamically loads `winmm.dll` (`waveOut*`) or degrades cleanly to silent mode.
//! - Other platforms / missing audio daemon: degrades cleanly to silent no-op.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

/// Maximum buffered stereo samples (~85 ms at 48 kHz = 4096 stereo frames = 8192 i16s).
const MAX_RING_SAMPLES: usize = 8192;

struct RingState {
    buf: VecDeque<i16>,
    closed: bool,
}

/// Non-blocking stereo PCM audio player.
pub struct AudioSink {
    sample_rate: u32,
    ring: Arc<(Mutex<RingState>, Condvar)>,
    muted: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl AudioSink {
    /// Creates a new audio sink at `sample_rate` Hz (interleaved stereo S16LE).
    pub fn new(sample_rate: u32) -> Self {
        let rate = sample_rate.clamp(8_000, 192_000);
        let ring = Arc::new((
            Mutex::new(RingState {
                buf: VecDeque::with_capacity(MAX_RING_SAMPLES),
                closed: false,
            }),
            Condvar::new(),
        ));
        let muted = Arc::new(AtomicBool::new(false));

        let ring_bg = Arc::clone(&ring);
        let worker = thread::Builder::new()
            .name("isovm-emu-audio".to_string())
            .spawn(move || {
                platform::audio_worker_loop(rate, ring_bg);
            })
            .ok();

        Self {
            sample_rate: rate,
            ring,
            muted,
            worker,
        }
    }

    /// Creates a silent no-op audio sink (used for headless tests or muted startup).
    pub fn silent() -> Self {
        Self {
            sample_rate: 44_100,
            ring: Arc::new((
                Mutex::new(RingState {
                    buf: VecDeque::new(),
                    closed: true,
                }),
                Condvar::new(),
            )),
            muted: Arc::new(AtomicBool::new(true)),
            worker: None,
        }
    }

    /// Returns the configured playback sample rate in Hz.
    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Pushes interleaved stereo S16LE samples without blocking the caller.
    /// Drops any trailing incomplete mono sample and drops oldest samples if the bounded ring
    /// buffer overflows.
    pub fn push_samples(&self, samples: &[i16]) {
        let even_len = samples.len() & !1;
        if even_len == 0 || self.muted.load(Ordering::Relaxed) {
            return;
        }
        let samples = &samples[..even_len];
        let (lock, cv) = &*self.ring;
        let Ok(mut state) = lock.lock() else {
            return;
        };
        if state.closed {
            return;
        }
        let incoming = samples.len();
        if incoming >= MAX_RING_SAMPLES {
            state.buf.clear();
            let start = incoming - MAX_RING_SAMPLES;
            // Align to stereo pair boundary.
            let aligned = start + (start & 1);
            state.buf.extend(&samples[aligned..]);
        } else {
            let overflow = state
                .buf
                .len()
                .saturating_add(incoming)
                .saturating_sub(MAX_RING_SAMPLES);
            if overflow > 0 {
                // Keep stereo L/R alignment by dropping an even count.
                let drop_count = (overflow + 1) & !1;
                let actual = drop_count.min(state.buf.len());
                state.buf.drain(..actual);
            }
            state.buf.extend(samples.iter().copied());
        }
        cv.notify_one();
    }

    /// Sets audio mute state.
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Release);
        if muted {
            if let Ok(mut state) = self.ring.0.lock() {
                state.buf.clear();
            }
        }
    }

    /// Returns whether audio output is muted.
    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Acquire)
    }
}

impl Drop for AudioSink {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.ring;
            if let Ok(mut state) = lock.lock() {
                state.closed = true;
                state.buf.clear();
                cv.notify_all();
            }
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{c_char, c_int, c_void, CString};

    const PA_STREAM_PLAYBACK: c_int = 1;
    const PA_SAMPLE_S16LE: c_int = 3;

    #[repr(C)]
    struct PaSampleSpec {
        format: c_int,
        rate: u32,
        channels: u8,
    }

    #[repr(C)]
    struct PaBufferAttr {
        maxlength: u32,
        tlength: u32,
        prebuf: u32,
        minreq: u32,
        fragsize: u32,
    }

    type PaSimpleNewFn = unsafe extern "C" fn(
        server: *const c_char,
        name: *const c_char,
        dir: c_int,
        dev: *const c_char,
        stream_name: *const c_char,
        ss: *const PaSampleSpec,
        map: *const c_void,
        attr: *const PaBufferAttr,
        error: *mut c_int,
    ) -> *mut c_void;

    type PaSimpleWriteFn = unsafe extern "C" fn(
        s: *mut c_void,
        data: *const c_void,
        bytes: usize,
        error: *mut c_int,
    ) -> c_int;

    type PaSimpleFreeFn = unsafe extern "C" fn(s: *mut c_void);

    pub fn audio_worker_loop(sample_rate: u32, ring: Arc<(Mutex<RingState>, Condvar)>) {
        let lib_name = CString::new("libpulse-simple.so.0").unwrap();
        // Safety: runtime dynamic load of PulseAudio simple client library (PipeWire provides it too).
        let handle = unsafe { libc::dlopen(lib_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            mark_closed(&ring);
            return;
        }

        let sym_new = CString::new("pa_simple_new").unwrap();
        let sym_write = CString::new("pa_simple_write").unwrap();
        let sym_free = CString::new("pa_simple_free").unwrap();

        let (pa_new, pa_write, pa_free) = unsafe {
            let p_new = libc::dlsym(handle, sym_new.as_ptr());
            let p_write = libc::dlsym(handle, sym_write.as_ptr());
            let p_free = libc::dlsym(handle, sym_free.as_ptr());
            if p_new.is_null() || p_write.is_null() || p_free.is_null() {
                libc::dlclose(handle);
                mark_closed(&ring);
                return;
            }
            (
                std::mem::transmute::<*mut c_void, PaSimpleNewFn>(p_new),
                std::mem::transmute::<*mut c_void, PaSimpleWriteFn>(p_write),
                std::mem::transmute::<*mut c_void, PaSimpleFreeFn>(p_free),
            )
        };

        let app_name = CString::new("Hypermachine").unwrap();
        let stream_name = CString::new("Emulator Audio").unwrap();
        let ss = PaSampleSpec {
            format: PA_SAMPLE_S16LE,
            rate: sample_rate,
            channels: 2,
        };
        // ~40ms target latency buffer.
        let tlength = ((sample_rate as u64 * 4 * 40) / 1000).max(2048) as u32;
        let ba = PaBufferAttr {
            maxlength: u32::MAX,
            tlength,
            prebuf: u32::MAX,
            minreq: u32::MAX,
            fragsize: u32::MAX,
        };
        let mut pa_err: c_int = 0;

        let stream = unsafe {
            pa_new(
                std::ptr::null(),
                app_name.as_ptr(),
                PA_STREAM_PLAYBACK,
                std::ptr::null(),
                stream_name.as_ptr(),
                &ss,
                std::ptr::null(),
                &ba,
                &mut pa_err,
            )
        };
        if stream.is_null() {
            unsafe { libc::dlclose(handle) };
            mark_closed(&ring);
            return;
        }

        let mut chunk: Vec<i16> = Vec::with_capacity(2048);
        let (lock, cv) = &*ring;
        'outer: loop {
            chunk.clear();
            {
                let Ok(mut state) = lock.lock() else {
                    break;
                };
                while state.buf.len() < 2 && !state.closed {
                    let Ok(guard) = cv.wait(state) else {
                        break 'outer;
                    };
                    state = guard;
                }
                if state.closed {
                    break;
                }
                let take = state.buf.len().min(2048) & !1;
                if take == 0 {
                    continue;
                }
                chunk.extend(state.buf.drain(..take));
            }

            let byte_len = chunk.len() * std::mem::size_of::<i16>();
            let rc = unsafe {
                pa_write(
                    stream,
                    chunk.as_ptr().cast::<c_void>(),
                    byte_len,
                    &mut pa_err,
                )
            };
            if rc < 0 {
                break;
            }
        }

        unsafe {
            pa_free(stream);
            libc::dlclose(handle);
        }
        mark_closed(&ring);
    }

    fn mark_closed(ring: &Arc<(Mutex<RingState>, Condvar)>) {
        if let Ok(mut s) = ring.0.lock() {
            s.closed = true;
            s.buf.clear();
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const WAVE_FORMAT_PCM: u16 = 1;
    const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
    const WHDR_DONE: u32 = 0x0000_0001;

    #[repr(C)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    struct WaveHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_recorded: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_loops: u32,
        lp_next: *mut WaveHdr,
        reserved: usize,
    }

    type WaveOutOpenFn = unsafe extern "system" fn(
        *mut *mut c_void,
        u32,
        *const WaveFormatEx,
        usize,
        usize,
        u32,
    ) -> u32;
    type WaveOutHdrFn = unsafe extern "system" fn(*mut c_void, *mut WaveHdr, u32) -> u32;
    type WaveOutSimpleFn = unsafe extern "system" fn(*mut c_void) -> u32;

    pub fn audio_worker_loop(sample_rate: u32, ring: Arc<(Mutex<RingState>, Condvar)>) {
        let wide: Vec<u16> = "winmm.dll\0".encode_utf16().collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            mark_closed(&ring);
            return;
        }

        let load_fn = |name: &[u8]| -> Option<*const c_void> {
            unsafe { GetProcAddress(module, name.as_ptr()).map(|f| f as *const c_void) }
        };

        let (Some(p_open), Some(p_prep), Some(p_write), Some(p_unprep), Some(p_reset), Some(p_close)) = (
            load_fn(b"waveOutOpen\0"),
            load_fn(b"waveOutPrepareHeader\0"),
            load_fn(b"waveOutWrite\0"),
            load_fn(b"waveOutUnprepareHeader\0"),
            load_fn(b"waveOutReset\0"),
            load_fn(b"waveOutClose\0"),
        ) else {
            unsafe { FreeLibrary(module) };
            mark_closed(&ring);
            return;
        };

        let (w_open, w_prep, w_write, w_unprep, w_reset, w_close): (
            WaveOutOpenFn,
            WaveOutHdrFn,
            WaveOutHdrFn,
            WaveOutHdrFn,
            WaveOutSimpleFn,
            WaveOutSimpleFn,
        ) = unsafe {
            (
                std::mem::transmute(p_open),
                std::mem::transmute(p_prep),
                std::mem::transmute(p_write),
                std::mem::transmute(p_unprep),
                std::mem::transmute(p_reset),
                std::mem::transmute(p_close),
            )
        };

        let fmt = WaveFormatEx {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: 2,
            n_samples_per_sec: sample_rate,
            n_avg_bytes_per_sec: sample_rate * 4,
            n_block_align: 4,
            w_bits_per_sample: 16,
            cb_size: 0,
        };
        let mut hwo: *mut c_void = std::ptr::null_mut();
        if unsafe { w_open(&mut hwo, WAVE_MAPPER, &fmt, 0, 0, 0) } != 0 || hwo.is_null() {
            unsafe { FreeLibrary(module) };
            mark_closed(&ring);
            return;
        }

        let hdr_size = std::mem::size_of::<WaveHdr>() as u32;
        let mut chunk: Vec<i16> = Vec::with_capacity(2048);
        let (lock, cv) = &*ring;
        'outer: loop {
            chunk.clear();
            {
                let Ok(mut state) = lock.lock() else {
                    break;
                };
                while state.buf.len() < 2 && !state.closed {
                    let Ok(guard) = cv.wait(state) else {
                        break 'outer;
                    };
                    state = guard;
                }
                if state.closed {
                    break;
                }
                let take = state.buf.len().min(2048) & !1;
                if take == 0 {
                    continue;
                }
                chunk.extend(state.buf.drain(..take));
            }

            let mut hdr = WaveHdr {
                lp_data: chunk.as_mut_ptr().cast::<u8>(),
                dw_buffer_length: (chunk.len() * 2) as u32,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: std::ptr::null_mut(),
                reserved: 0,
            };
            unsafe {
                if w_prep(hwo, &mut hdr, hdr_size) == 0 {
                    if w_write(hwo, &mut hdr, hdr_size) == 0 {
                        while (std::ptr::read_volatile(&hdr.dw_flags) & WHDR_DONE) == 0 {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                    let _ = w_unprep(hwo, &mut hdr, hdr_size);
                }
            }
        }

        unsafe {
            let _ = w_reset(hwo);
            let _ = w_close(hwo);
            FreeLibrary(module);
        }
        mark_closed(&ring);
    }

    fn mark_closed(ring: &Arc<(Mutex<RingState>, Condvar)>) {
        if let Ok(mut s) = ring.0.lock() {
            s.closed = true;
            s.buf.clear();
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub fn audio_worker_loop(_sample_rate: u32, ring: Arc<(Mutex<RingState>, Condvar)>) {
        if let Ok(mut s) = ring.0.lock() {
            s.closed = true;
            s.buf.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_sink_silent_and_mute_toggle() {
        let sink = AudioSink::silent();
        assert!(sink.is_muted());
        assert_eq!(sink.sample_rate(), 44_100);
        sink.push_samples(&[100, -100, 200, -200]);
        sink.set_muted(false);
        assert!(!sink.is_muted());
        sink.set_muted(true);
        assert!(sink.is_muted());
    }

    #[test]
    fn push_samples_only_enqueues_complete_stereo_frames() {
        // Construct an open sink without a background worker so we can inspect the ring directly.
        let sink = AudioSink {
            sample_rate: 48_000,
            ring: Arc::new((
                Mutex::new(RingState {
                    buf: VecDeque::with_capacity(MAX_RING_SAMPLES),
                    closed: false,
                }),
                Condvar::new(),
            )),
            muted: Arc::new(AtomicBool::new(false)),
            worker: None,
        };
        assert_eq!(sink.sample_rate(), 48_000);

        // Single stray sample must not be enqueued (prevents odd-length buffer spin).
        sink.push_samples(&[1234]);
        assert_eq!(sink.ring.0.lock().unwrap().buf.len(), 0);

        // Odd slice of 3 samples must enqueue only the first complete stereo pair.
        sink.push_samples(&[10, 20, 30]);
        let buf = &sink.ring.0.lock().unwrap().buf;
        assert_eq!(buf.len(), 2);
        assert_eq!(buf[0], 10);
        assert_eq!(buf[1], 20);
    }
}
