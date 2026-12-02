# stse-crypto-platforms : mbedTLS

STSELib cryptographic platform based on [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6 LTS (legacy crypto API).<br>
It provides the same `stse_platform_*` services as the `STM32_Cryptographic` branch (STM32 Cryptographic library / CMOX), so that a host can use mbedTLS as single cryptographic library, for example in a TLS application.

| File | Services |
| --- | --- |
| `STSELib/stse_platform_crypto_init.c` | Platform initialization |
| `STSELib/stse_platform_hash.c` | Hash (SHA-1, SHA-2, SHA-3), HMAC-SHA256 based HKDF (extract, expand, compute) |
| `STSELib/stse_platform_aes.c` | AES-CMAC (host session), AES-CBC, AES-ECB |
| `STSELib/stse_platform_ecc.c` | ECDSA verify / sign, key pair generation, ECDH, AES key wrap (RFC 3394) |

## Requirements

- STSELib v1.1.x
- Mbed TLS 3.6.x include directory in the project include path
- `MBEDTLS_CONFIG_FILE` (or the default configuration) with the modules needed by the enabled STSELib services :

| STSELib configuration (`stse_conf.h`) | mbedTLS modules |
| --- | --- |
| Always | `MBEDTLS_MD_C`, `MBEDTLS_SHA256_C` |
| `STSE_CONF_HASH_*` | Corresponding `MBEDTLS_SHAxxx_C` / `MBEDTLS_SHA3_C` |
| `STSE_CONF_ECC_*` | `MBEDTLS_ECP_C`, `MBEDTLS_BIGNUM_C`, `MBEDTLS_ECDSA_C`, corresponding `MBEDTLS_ECP_DP_xxx_ENABLED` |
| `STSE_CONF_USE_HOST_SESSION` | `MBEDTLS_AES_C`, `MBEDTLS_CIPHER_C`, `MBEDTLS_CMAC_C`, `MBEDTLS_CIPHER_MODE_CBC` |
| Host / symmetric key establishment | Same as host session + `MBEDTLS_HKDF_C`, `MBEDTLS_ECDH_C` |
| Wrapped key provisioning | `MBEDTLS_NIST_KW_C` |

## Limitations

- Edwards 25519 (EdDSA) is not supported by mbedTLS : the related services return an error.
- Key pair generation and signature use the host random source (`stse_platform_generate_random`), like the `STM32_Cryptographic` branch.
- If the application defines `MBEDTLS_ECDSA_SIGN_ALT` (for example to sign with a key stored in the STSAFE-A), `stse_platform_ecc_sign` goes through the application implementation of `mbedtls_ecdsa_sign`.
