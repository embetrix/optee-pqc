# optee-pqc

Post-quantum cryptography in an OP-TEE Trusted Application (TA) using
[leancrypto](https://github.com/smuellerDD/leancrypto), with a Linux command-line
client and C API.

The TA links leancrypto directly and exposes operations through a custom command
interface. Private keys stay in the TA. KEM shared secrets are returned to Linux.

| Algorithm | FIPS | Parameter sets | Operations |
| --- | --- | --- | --- |
| ML-KEM | [203](https://csrc.nist.gov/pubs/fips/203/final) | 512, 768, 1024 | Key generation, encapsulation, decapsulation |
| ML-DSA | [204](https://csrc.nist.gov/pubs/fips/204/final) | 44, 65, 87 | Key generation, signing, verification |

## Build

Requires a Linux cross-compilation SDK, matching OP-TEE TA devkit, CMake 3.22+,
Make, GCC, Meson, Ninja and the devkit's Python signing dependencies.

```sh
git submodule update --init external/leancrypto
cmake -S . -B build \
  -DCMAKE_TOOLCHAIN_FILE=/sdk/toolchain.cmake \
  -DPQC_BUILD_CLIENT=ON -DPQC_BUILD_TA=ON -DPQC_BUILD_TESTS=ON \
  -DPQC_TA_DEV_KIT=/path/to/export-ta_arm64 \
  -DPQC_TA_CROSS_COMPILE=aarch64-linux-gnu-
cmake --build build
DESTDIR=/path/to/staging cmake --install build --prefix /usr
```

Deploy the binaries and TA to a target running OP-TEE and `tee-supplicant`.
Optional ARM64 assembly: `-DPQC_LEANCRYPTO_ASM=ON`, requiring a devkit built with
`CFG_TA_FLOAT_SUPPORT=y`. ML-KEM-512 and ML-DSA-44 retain portable C PQC code.

## Usage

Algorithms: `mlkem512`, `mlkem768`, `mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87`.
Output files must not already exist. All callers with TA access share the key
namespace and can use or delete stored keys.

```sh
# Sign and verify
id=$(pqc_tz_client generate mldsa65)
pqc_tz_client public "$id" public.bin
pqc_tz_client sign "$id" message.bin signature.bin
pqc_tz_client verify public.bin message.bin signature.bin
pqc_tz_client list
pqc_tz_client delete "$id"

# Encapsulate and decapsulate
id=$(pqc_tz_client generate mlkem768)
pqc_tz_client public "$id" kem-public.bin
pqc_tz_client encap kem-public.bin ciphertext.bin secret.bin
pqc_tz_client decap "$id" ciphertext.bin recovered.bin
cmp secret.bin recovered.bin
pqc_tz_client delete "$id"
```

Sign/verify accept an optional final context-file argument (up to 255 bytes).
Messages stream in 16 KiB chunks by default. Configure `PQC_MAX_CHUNK_SIZE`
(1–65536) identically for client and TA. The [C API](client/pqc_tz_client.h)
provides multipart operations. One-shot calls accept up to 64 KiB.
Preserve OP-TEE storage across reboots to retain keys.

## Tests and benchmarks

```sh
pqc_tz_test                     # All six parameter sets and multipart/API tests
pqc-tz-cli-test.sh              # CLI and file-handling smoke test
pqc_tz_bench --profile quick --output results-quick
pqc_tz_bench --profile full --output results-full
```

Reports contain CSV samples, statistics and build/platform metadata.
Timings cover TEE invocations, including TA key storage.
See `pqc_tz_bench --help` for options.
