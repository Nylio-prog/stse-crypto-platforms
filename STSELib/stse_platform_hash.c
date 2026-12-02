/******************************************************************************
 * \file	stse_platform_hash.c
 * \brief   STSecureElement HASH platform file (mbedTLS)
 * \author  STMicroelectronics - CS application team
 *
 ******************************************************************************
 * \attention
 *
 * <h2><center>&copy; COPYRIGHT 2022 STMicroelectronics</center></h2>
 *
 * This software is licensed under terms that can be found in the LICENSE file in
 * the root directory of this software component.
 * If no LICENSE file comes with this software, it is provided AS-IS.
 *
 ******************************************************************************
 */

/* Includes ------------------------------------------------------------------*/
#include <string.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "stse_conf.h"
#include "stselib.h"

#define STSE_PLATFORM_SHA256_SIZE 32u

static mbedtls_md_type_t stse_platform_get_mbedtls_md_type(stse_hash_algorithm_t hash_algo) {
    switch (hash_algo) {
#ifdef STSE_CONF_HASH_SHA_1
    case STSE_SHA_1:
        return MBEDTLS_MD_SHA1;
#endif
#ifdef STSE_CONF_HASH_SHA_224
    case STSE_SHA_224:
        return MBEDTLS_MD_SHA224;
#endif
#ifdef STSE_CONF_HASH_SHA_256
    case STSE_SHA_256:
        return MBEDTLS_MD_SHA256;
#endif
#ifdef STSE_CONF_HASH_SHA_384
    case STSE_SHA_384:
        return MBEDTLS_MD_SHA384;
#endif
#ifdef STSE_CONF_HASH_SHA_512
    case STSE_SHA_512:
        return MBEDTLS_MD_SHA512;
#endif
#ifdef STSE_CONF_HASH_SHA_3_256
    case STSE_SHA3_256:
        return MBEDTLS_MD_SHA3_256;
#endif
#ifdef STSE_CONF_HASH_SHA_3_384
    case STSE_SHA3_384:
        return MBEDTLS_MD_SHA3_384;
#endif
#ifdef STSE_CONF_HASH_SHA_3_512
    case STSE_SHA3_512:
        return MBEDTLS_MD_SHA3_512;
#endif
    default:
        return MBEDTLS_MD_NONE;
    }
}

stse_ReturnCode_t stse_platform_hash_compute(stse_hash_algorithm_t hash_algo,
                                             PLAT_UI8 *pPayload, PLAT_UI16 payload_length,
                                             PLAT_UI8 *pHash, PLAT_UI16 *hash_length) {
    const mbedtls_md_info_t *pMd_info;

    if ((pHash == NULL) || (hash_length == NULL) || ((pPayload == NULL) && (payload_length != 0u))) {
        return STSE_PLATFORM_HASH_ERROR;
    }

    pMd_info = mbedtls_md_info_from_type(stse_platform_get_mbedtls_md_type(hash_algo));
    if (pMd_info == NULL) {
        return STSE_PLATFORM_HASH_ERROR;
    }

    /*- Expected digest length must match the selected algorithm */
    if (mbedtls_md_get_size(pMd_info) != *hash_length) {
        return STSE_PLATFORM_HASH_ERROR;
    }

    if (mbedtls_md(pMd_info, pPayload, payload_length, pHash) != 0) {
        return STSE_PLATFORM_HASH_ERROR;
    }

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_hmac_sha256_extract(PLAT_UI8 *pSalt, PLAT_UI16 salt_length,
                                                    PLAT_UI8 *pInput_keying_material, PLAT_UI16 input_keying_material_length,
                                                    PLAT_UI8 *pPseudorandom_key, PLAT_UI16 pseudorandom_key_expected_length) {
    const mbedtls_md_info_t *pMd_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    PLAT_UI8 prk[STSE_PLATFORM_SHA256_SIZE];

    if ((pMd_info == NULL) || (pPseudorandom_key == NULL) ||
        (pseudorandom_key_expected_length == 0u) || (pseudorandom_key_expected_length > STSE_PLATFORM_SHA256_SIZE)) {
        return STSE_PLATFORM_HKDF_ERROR;
    }

    /* RFC 5869 : PRK = HMAC-Hash(salt, IKM) */
    if (mbedtls_md_hmac(pMd_info,
                        pSalt, salt_length,
                        pInput_keying_material, input_keying_material_length,
                        prk) != 0) {
        mbedtls_platform_zeroize(prk, sizeof(prk));
        return STSE_PLATFORM_HKDF_ERROR;
    }

    memcpy(pPseudorandom_key, prk, pseudorandom_key_expected_length);
    mbedtls_platform_zeroize(prk, sizeof(prk));

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_hmac_sha256_expand(PLAT_UI8 *pPseudorandom_key, PLAT_UI16 pseudorandom_key_length,
                                                   PLAT_UI8 *pInfo, PLAT_UI16 info_length,
                                                   PLAT_UI8 *pOutput_keying_material, PLAT_UI16 output_keying_material_length) {
#if defined(MBEDTLS_HKDF_C)
    const mbedtls_md_info_t *pMd_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if ((pMd_info == NULL) || (pOutput_keying_material == NULL)) {
        return STSE_PLATFORM_HKDF_ERROR;
    }

    /*	RFC 5869 : output keying material must be L <= 255*HashLen (checked by mbedTLS) */
    if (mbedtls_hkdf_expand(pMd_info,
                            pPseudorandom_key, pseudorandom_key_length,
                            pInfo, info_length,
                            pOutput_keying_material, output_keying_material_length) != 0) {
        mbedtls_platform_zeroize(pOutput_keying_material, output_keying_material_length);
        return STSE_PLATFORM_HKDF_ERROR;
    }

    return STSE_OK;
#else
    (void)pPseudorandom_key;
    (void)pseudorandom_key_length;
    (void)pInfo;
    (void)info_length;
    (void)pOutput_keying_material;
    (void)output_keying_material_length;
    return STSE_PLATFORM_HKDF_ERROR;
#endif /* MBEDTLS_HKDF_C */
}

stse_ReturnCode_t stse_platform_hmac_sha256_compute(PLAT_UI8 *pSalt, PLAT_UI16 salt_length,
                                                    PLAT_UI8 *pInput_keying_material, PLAT_UI16 input_keying_material_length,
                                                    PLAT_UI8 *pInfo, PLAT_UI16 info_length,
                                                    PLAT_UI8 *pOutput_keying_material, PLAT_UI16 output_keying_material_length) {
    stse_ReturnCode_t ret;
    PLAT_UI8 prk[STSE_PLATFORM_SHA256_SIZE];

    /* - HKDF-SHA256 = Extract then Expand (RFC 5869) */
    ret = stse_platform_hmac_sha256_extract(pSalt, salt_length,
                                            pInput_keying_material, input_keying_material_length,
                                            prk, STSE_PLATFORM_SHA256_SIZE);
    if (ret == STSE_OK) {
        ret = stse_platform_hmac_sha256_expand(prk, STSE_PLATFORM_SHA256_SIZE,
                                               pInfo, info_length,
                                               pOutput_keying_material, output_keying_material_length);
    }

    mbedtls_platform_zeroize(prk, sizeof(prk));

    return ret;
}
