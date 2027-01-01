#!/usr/bin/env bash
# Generate a local Root CA + Code Signing certificate (OpenSSL) if needed,
# and Authenticode-sign a Windows .exe with SHA-256, page hashes (-ph),
# and RFC 3161 timestamping via osslsigncode.
#
# Usage:
#   bash scripts/sign-windows.sh [input.exe] [output.exe] [--offline]
#
# Defaults:
#   input.exe  = target/x86_64-pc-windows-gnullvm/release/isovm.exe
#   output.exe = in-place (replaces input.exe atomically)
#
# Environment overrides:
#   CERT_DIR   = directory for keys and certificates (default: ./certs)
#   ORG_NAME   = Organization name (default: IsoVM Project)
#   ROOT_CN    = Root CA Common Name (default: IsoVM Internal Root CA)
#   SIGNER_CN  = Code Signing Common Name (default: IsoVM Code Signing)
#   TSA_URL    = Custom RFC 3161 timestamp server URL

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OFFLINE=0
POSITIONAL=()
for arg in "$@"; do
  case "$arg" in
    --offline) OFFLINE=1 ;;
    -h|--help)
      sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) POSITIONAL+=("$arg") ;;
  esac
done

INPUT_EXE="${POSITIONAL[0]:-${REPO_ROOT}/target/x86_64-pc-windows-gnullvm/release/isovm.exe}"
OUTPUT_EXE="${POSITIONAL[1]:-${INPUT_EXE}}"

CERT_DIR="${CERT_DIR:-${REPO_ROOT}/certs}"
ORG_NAME="${ORG_NAME:-IsoVM Project}"
ROOT_CN="${ROOT_CN:-IsoVM Internal Root CA}"
SIGNER_CN="${SIGNER_CN:-IsoVM Code Signing}"
APP_DESC="${APP_DESC:-IsoVM Portable Virtual Machine}"
APP_URL="${APP_URL:-https://github.com/reprepo/Hypermachine}"

ROOT_KEY="${CERT_DIR}/isovm-root-ca.key"
ROOT_CRT="${CERT_DIR}/isovm-root-ca.crt"
ROOT_CER="${CERT_DIR}/isovm-root-ca.cer"
SIGN_KEY="${CERT_DIR}/isovm-codesign.key"
SIGN_CSR="${CERT_DIR}/isovm-codesign.csr"
SIGN_CRT="${CERT_DIR}/isovm-codesign.crt"
SIGN_CER="${CERT_DIR}/isovm-codesign.cer"
CHAIN_PEM="${CERT_DIR}/isovm-codesign-chain.pem"

for tool in openssl osslsigncode; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: Required tool '$tool' not found in PATH." >&2
    exit 1
  fi
done

if [ ! -f "${INPUT_EXE}" ]; then
  echo "ERROR: Input executable not found: ${INPUT_EXE}" >&2
  echo "Build it first with:" >&2
  echo "  cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli" >&2
  exit 1
fi

mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

# ---------------------------------------------------------------------------
# 1. Generate internal Root CA (10 years) if not already present
# ---------------------------------------------------------------------------
if [ ! -f "${ROOT_KEY}" ] || [ ! -f "${ROOT_CRT}" ]; then
  echo "=== [1/4] Generating Root CA (${ROOT_CN}) ==="
  ROOT_CFG="$(mktemp)"
  cat > "${ROOT_CFG}" <<EOF
[req]
prompt = no
distinguished_name = dn
x509_extensions = v3_ca

[dn]
O = ${ORG_NAME}
CN = ${ROOT_CN}

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

  openssl genrsa -out "${ROOT_KEY}" 4096 2>/dev/null
  chmod 600 "${ROOT_KEY}"
  openssl req -x509 -new -nodes \
    -key "${ROOT_KEY}" \
    -sha256 -days 3650 \
    -config "${ROOT_CFG}" \
    -out "${ROOT_CRT}"
  rm -f "${ROOT_CFG}"

  openssl x509 -in "${ROOT_CRT}" -outform DER -out "${ROOT_CER}"
  echo "  Root CA created: ${ROOT_CER}"
else
  echo "=== [1/4] Reusing existing Root CA: ${ROOT_CRT} ==="
  [ -f "${ROOT_CER}" ] || openssl x509 -in "${ROOT_CRT}" -outform DER -out "${ROOT_CER}"
fi

# ---------------------------------------------------------------------------
# 2. Generate Code Signing certificate signed by Root CA (5 years)
# ---------------------------------------------------------------------------
if [ ! -f "${SIGN_KEY}" ] || [ ! -f "${SIGN_CRT}" ]; then
  echo "=== [2/4] Generating Code Signing certificate (${SIGNER_CN}) ==="
  SIGN_CFG="$(mktemp)"
  EXT_CFG="$(mktemp)"

  cat > "${SIGN_CFG}" <<EOF
[req]
prompt = no
distinguished_name = dn

[dn]
O = ${ORG_NAME}
CN = ${SIGNER_CN}
EOF

  cat > "${EXT_CFG}" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF

  openssl genrsa -out "${SIGN_KEY}" 3072 2>/dev/null
  chmod 600 "${SIGN_KEY}"
  openssl req -new -key "${SIGN_KEY}" -config "${SIGN_CFG}" -out "${SIGN_CSR}"
  openssl x509 -req \
    -in "${SIGN_CSR}" \
    -CA "${ROOT_CRT}" \
    -CAkey "${ROOT_KEY}" \
    -CAcreateserial \
    -sha256 -days 1825 \
    -extfile "${EXT_CFG}" \
    -out "${SIGN_CRT}"
  rm -f "${SIGN_CFG}" "${EXT_CFG}" "${SIGN_CSR}"

  openssl x509 -in "${SIGN_CRT}" -outform DER -out "${SIGN_CER}"
  cat "${SIGN_CRT}" "${ROOT_CRT}" > "${CHAIN_PEM}"
  echo "  Code Signing cert created: ${SIGN_CER}"
else
  echo "=== [2/4] Reusing existing Code Signing cert: ${SIGN_CRT} ==="
  [ -f "${SIGN_CER}" ] || openssl x509 -in "${SIGN_CRT}" -outform DER -out "${SIGN_CER}"
  [ -f "${CHAIN_PEM}" ] || cat "${SIGN_CRT}" "${ROOT_CRT}" > "${CHAIN_PEM}"
fi

# ---------------------------------------------------------------------------
# 3. Sign the PE executable with Authenticode (SHA-256 + page hashes + RFC3161)
# ---------------------------------------------------------------------------
echo "=== [3/4] Signing ${INPUT_EXE} ==="
TMP_CLEAN="$(mktemp "${CERT_DIR}/.clean.XXXXXX.exe")"
TMP_SIGNED="$(mktemp "${CERT_DIR}/.signed.XXXXXX.exe")"
rm -f "${TMP_CLEAN}" "${TMP_SIGNED}"
trap 'rm -f "${TMP_CLEAN}" "${TMP_SIGNED}"' EXIT

# If already signed, strip old signature cleanly before re-signing
if osslsigncode remove-signature -in "${INPUT_EXE}" -out "${TMP_CLEAN}" >/dev/null 2>&1; then
  SIGN_SRC="${TMP_CLEAN}"
else
  SIGN_SRC="${INPUT_EXE}"
fi

COMMON_ARGS=(
  -certs "${CHAIN_PEM}"
  -key "${SIGN_KEY}"
  -h sha256
  -ph
  -n "${APP_DESC}"
  -i "${APP_URL}"
)

TIMESTAMPED=0
if [ "${OFFLINE}" -eq 0 ]; then
  if [ -n "${TSA_URL:-}" ]; then
    TSA_CANDIDATES=("${TSA_URL}")
  else
    TSA_CANDIDATES=(
      "http://timestamp.digicert.com"
      "http://timestamp.sectigo.com"
      "http://timestamp.globalsign.com/tsa/r6advanced1"
    )
  fi

  for tsa in "${TSA_CANDIDATES[@]}"; do
    echo "  Trying RFC 3161 timestamp server: ${tsa}"
    if osslsigncode sign "${COMMON_ARGS[@]}" -ts "${tsa}" -in "${SIGN_SRC}" -out "${TMP_SIGNED}"; then
      TIMESTAMPED=1
      break
    fi
    rm -f "${TMP_SIGNED}"
  done

  if [ "${TIMESTAMPED}" -eq 0 ]; then
    echo "WARNING: All RFC 3161 TSA servers failed; falling back to offline signature (no timestamp)." >&2
    osslsigncode sign "${COMMON_ARGS[@]}" -in "${SIGN_SRC}" -out "${TMP_SIGNED}"
  fi
else
  echo "  Offline mode: signing without external timestamp server."
  osslsigncode sign "${COMMON_ARGS[@]}" -in "${SIGN_SRC}" -out "${TMP_SIGNED}"
fi

mkdir -p "$(dirname "${OUTPUT_EXE}")"
mv -f "${TMP_SIGNED}" "${OUTPUT_EXE}"
chmod 755 "${OUTPUT_EXE}"

# ---------------------------------------------------------------------------
# 4. Verify signature & certificate chain
# ---------------------------------------------------------------------------
echo "=== [4/4] Verifying signature ==="
VERIFY_ARGS=(-CAfile "${ROOT_CRT}" -in "${OUTPUT_EXE}")
if [ "${TIMESTAMPED}" -eq 1 ] && [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  VERIFY_ARGS+=(-TSA-CAfile /etc/ssl/certs/ca-certificates.crt)
else
  VERIFY_ARGS+=(-ignore-timestamp)
fi
osslsigncode verify "${VERIFY_ARGS[@]}"

echo ""
echo "Signed executable : ${OUTPUT_EXE}"
echo "Root CA (.cer)    : ${ROOT_CER}  (import to Cert:\\LocalMachine\\Root)"
echo "Signer  (.cer)    : ${SIGN_CER}  (import to Cert:\\LocalMachine\\TrustedPublisher)"
echo "SHA-256 thumbprints:"
echo -n "  Root CA : " && openssl x509 -in "${ROOT_CRT}" -noout -fingerprint -sha256 | cut -d= -f2
echo -n "  Signer  : " && openssl x509 -in "${SIGN_CRT}" -noout -fingerprint -sha256 | cut -d= -f2
