/******************************************************************************
 * \file	stse_platform_ecc.c
 * \brief   STSecureElement ECC platform file (mbedTLS)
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

#include "mbedtls/bignum.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/nist_kw.h"
#include "mbedtls/platform_util.h"
#include "stse_conf.h"
#include "stselib.h"

/* Largest supported coordinate : NIST P-521 (66 bytes) */
#define STSE_PLATFORM_ECC_MAX_COORDINATE_SIZE 66u
/* Uncompressed point : 0x04 | X | Y */
#define STSE_PLATFORM_ECC_MAX_POINT_SIZE (1u + (2u * STSE_PLATFORM_ECC_MAX_COORDINATE_SIZE))

/*
 * Notes on this mbedTLS port:
 * - Public keys are exchanged with STSELib as raw X|Y (Weierstrass curves) or as the
 *   32-byte little-endian u-coordinate (Curve25519, RFC 7748).
 * - Signatures are raw R|S.
 * - Edwards 25519 (EdDSA) is not supported by mbedTLS: the related services return an error.
 * - Random numbers for key generation and signature come from the host platform
 *   (stse_platform_generate_random), as in the STM32 Cryptographic library port.
 */

#if defined(STSE_CONF_ECC_NIST_P_256) || defined(STSE_CONF_ECC_NIST_P_384) || defined(STSE_CONF_ECC_NIST_P_521) ||                \
    defined(STSE_CONF_ECC_BRAINPOOL_P_256) || defined(STSE_CONF_ECC_BRAINPOOL_P_384) || defined(STSE_CONF_ECC_BRAINPOOL_P_512) || \
    defined(STSE_CONF_ECC_CURVE_25519) || defined(STSE_CONF_ECC_EDWARD_25519)
#define STSE_PLATFORM_ECC_ENABLED
#endif

#ifdef STSE_PLATFORM_ECC_ENABLED

static mbedtls_ecp_group_id stse_platform_get_mbedtls_group_id(stse_ecc_key_type_t key_type) {
    switch (key_type) {
#ifdef STSE_CONF_ECC_NIST_P_256
    case STSE_ECC_KT_NIST_P_256:
        return MBEDTLS_ECP_DP_SECP256R1;
#endif
#ifdef STSE_CONF_ECC_NIST_P_384
    case STSE_ECC_KT_NIST_P_384:
        return MBEDTLS_ECP_DP_SECP384R1;
#endif
#ifdef STSE_CONF_ECC_NIST_P_521
    case STSE_ECC_KT_NIST_P_521:
        return MBEDTLS_ECP_DP_SECP521R1;
#endif
#ifdef STSE_CONF_ECC_BRAINPOOL_P_256
    case STSE_ECC_KT_BP_P_256:
        return MBEDTLS_ECP_DP_BP256R1;
#endif
#ifdef STSE_CONF_ECC_BRAINPOOL_P_384
    case STSE_ECC_KT_BP_P_384:
        return MBEDTLS_ECP_DP_BP384R1;
#endif
#ifdef STSE_CONF_ECC_BRAINPOOL_P_512
    case STSE_ECC_KT_BP_P_512:
        return MBEDTLS_ECP_DP_BP512R1;
#endif
#ifdef STSE_CONF_ECC_CURVE_25519
    case STSE_ECC_KT_CURVE25519:
        return MBEDTLS_ECP_DP_CURVE25519;
#endif
    default:
        /* Edwards 25519 is not supported by mbedTLS */
        return MBEDTLS_ECP_DP_NONE;
    }
}

static int stse_platform_ecc_rng(void *pRng_ctx, unsigned char *pBuffer, size_t length) {
    size_t offset = 0u;

    (void)pRng_ctx;

    while (offset < length) {
        PLAT_UI32 rnd = stse_platform_generate_random();
        size_t remaining = length - offset;
        size_t chunk = (remaining < sizeof(rnd)) ? remaining : sizeof(rnd);
        memcpy(&pBuffer[offset], &rnd, chunk);
        offset += chunk;
    }

    return 0;
}

/* Byte length of one coordinate (or of the private key) for the loaded group */
static size_t stse_platform_get_coordinate_size(const mbedtls_ecp_group *pGrp) {
    return (pGrp->pbits + 7u) / 8u;
}

/* Read a public key in STSELib format into an mbedTLS point */
static int stse_platform_read_public_key(const mbedtls_ecp_group *pGrp, mbedtls_ecp_point *pQ, const PLAT_UI8 *pPubKey) {
    PLAT_UI8 point[STSE_PLATFORM_ECC_MAX_POINT_SIZE];
    size_t coordinate_size = stse_platform_get_coordinate_size(pGrp);
    int ret;

    if (mbedtls_ecp_get_type(pGrp) == MBEDTLS_ECP_TYPE_MONTGOMERY) {
        /* Curve25519 : 32-byte little-endian u-coordinate */
        ret = mbedtls_ecp_point_read_binary(pGrp, pQ, pPubKey, coordinate_size);
    } else {
        /* Weierstrass : add the uncompressed point tag in front of X|Y */
        point[0] = 0x04;
        memcpy(&point[1], pPubKey, 2u * coordinate_size);
        ret = mbedtls_ecp_point_read_binary(pGrp, pQ, point, 1u + (2u * coordinate_size));
    }

    if (ret == 0) {
        ret = mbedtls_ecp_check_pubkey(pGrp, pQ);
    }

    return ret;
}

stse_ReturnCode_t stse_platform_ecc_verify(
    stse_ecc_key_type_t key_type,
    const PLAT_UI8 *pPubKey,
    PLAT_UI8 *pDigest,
    PLAT_UI16 digestLen,
    PLAT_UI8 *pSignature) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_id grp_id = stse_platform_get_mbedtls_group_id(key_type);
    size_t coordinate_size;
    int ret;

    if ((pPubKey == NULL) || (pDigest == NULL) || (pSignature == NULL) ||
        (key_type >= STSE_ECC_KT_INVALID) || (digestLen == 0u) || (grp_id == MBEDTLS_ECP_DP_NONE)) {
        return STSE_PLATFORM_INVALID_PARAMETER;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    ret = mbedtls_ecp_group_load(&grp, grp_id);

    /* - No signature with Curve25519 (key agreement only) */
    if ((ret == 0) && (mbedtls_ecp_get_type(&grp) != MBEDTLS_ECP_TYPE_SHORT_WEIERSTRASS)) {
        ret = MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }

    if (ret == 0) {
        coordinate_size = stse_platform_get_coordinate_size(&grp);
        ret = stse_platform_read_public_key(&grp, &Q, pPubKey);
        if (ret == 0) {
            ret = mbedtls_mpi_read_binary(&r, pSignature, coordinate_size);
        }
        if (ret == 0) {
            ret = mbedtls_mpi_read_binary(&s, &pSignature[coordinate_size], coordinate_size);
        }
    }

    /* - Perform ECDSA verify */
    if (ret == 0) {
        ret = mbedtls_ecdsa_verify(&grp, pDigest, digestLen, &Q, &r, &s);
    }

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);

    if (ret != 0) {
        return STSE_PLATFORM_ECC_VERIFY_ERROR;
    }

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_ecc_generate_key_pair(
    stse_ecc_key_type_t key_type,
    PLAT_UI8 *pPrivKey,
    PLAT_UI8 *pPubKey) {
    mbedtls_ecp_keypair keypair;
    mbedtls_ecp_group_id grp_id = stse_platform_get_mbedtls_group_id(key_type);
    PLAT_UI8 point[STSE_PLATFORM_ECC_MAX_POINT_SIZE];
    size_t coordinate_size;
    size_t length = 0u;
    int ret;

    if ((pPrivKey == NULL) || (pPubKey == NULL) || (key_type >= STSE_ECC_KT_INVALID) ||
        (grp_id == MBEDTLS_ECP_DP_NONE)) {
        return STSE_PLATFORM_INVALID_PARAMETER;
    }

    mbedtls_ecp_keypair_init(&keypair);

    /* - Generate key pair */
    ret = mbedtls_ecp_gen_key(grp_id, &keypair, stse_platform_ecc_rng, NULL);

    if (ret == 0) {
        coordinate_size = stse_platform_get_coordinate_size(&keypair.MBEDTLS_PRIVATE(grp));

        /* - Export private key (big-endian, or little-endian for Curve25519) */
        ret = mbedtls_ecp_write_key_ext(&keypair, &length, pPrivKey, coordinate_size);

        /* - Export public key */
        if (ret == 0) {
            ret = mbedtls_ecp_write_public_key(&keypair, MBEDTLS_ECP_PF_UNCOMPRESSED, &length, point, sizeof(point));
        }
        if (ret == 0) {
            if (mbedtls_ecp_get_type(&keypair.MBEDTLS_PRIVATE(grp)) == MBEDTLS_ECP_TYPE_MONTGOMERY) {
                memcpy(pPubKey, point, length);
            } else {
                /* Remove the uncompressed point tag (0x04) */
                memcpy(pPubKey, &point[1], length - 1u);
            }
        }
    }

    mbedtls_ecp_keypair_free(&keypair);
    mbedtls_platform_zeroize(point, sizeof(point));

    if (ret != 0) {
        return STSE_PLATFORM_ECC_GENERATE_KEY_PAIR_ERROR;
    }

    return STSE_OK;
}

#if defined(STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED) || \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT_AUTHENTICATED) ||   \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED)

stse_ReturnCode_t stse_platform_ecc_sign(
    stse_ecc_key_type_t key_type,
    PLAT_UI8 *pPrivKey,
    PLAT_UI8 *pDigest,
    PLAT_UI16 digestLen,
    PLAT_UI8 *pSignature) {
    mbedtls_ecp_keypair keypair;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_id grp_id = stse_platform_get_mbedtls_group_id(key_type);
    size_t coordinate_size = 0u;
    int ret;

    if ((pPrivKey == NULL) || (pDigest == NULL) || (pSignature == NULL) ||
        (key_type >= STSE_ECC_KT_INVALID) || (digestLen == 0u) || (grp_id == MBEDTLS_ECP_DP_NONE)) {
        return STSE_PLATFORM_INVALID_PARAMETER;
    }

    mbedtls_ecp_keypair_init(&keypair);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    ret = mbedtls_ecp_group_load(&keypair.MBEDTLS_PRIVATE(grp), grp_id);
    if ((ret == 0) && (mbedtls_ecp_get_type(&keypair.MBEDTLS_PRIVATE(grp)) != MBEDTLS_ECP_TYPE_SHORT_WEIERSTRASS)) {
        ret = MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }
    if (ret == 0) {
        coordinate_size = stse_platform_get_coordinate_size(&keypair.MBEDTLS_PRIVATE(grp));
        mbedtls_ecp_group_free(&keypair.MBEDTLS_PRIVATE(grp));
        ret = mbedtls_ecp_read_key(grp_id, &keypair, pPrivKey, coordinate_size);
    }

    /* - Perform ECDSA sign */
    if (ret == 0) {
        ret = mbedtls_ecdsa_sign(&keypair.MBEDTLS_PRIVATE(grp), &r, &s, &keypair.MBEDTLS_PRIVATE(d),
                                 pDigest, digestLen, stse_platform_ecc_rng, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&r, pSignature, coordinate_size);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&s, &pSignature[coordinate_size], coordinate_size);
    }

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_keypair_free(&keypair);

    if (ret != 0) {
        return STSE_PLATFORM_ECC_SIGN_ERROR;
    }

    return STSE_OK;
}
#endif /* STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED || STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT_AUTHENTICATED ||
			STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED */

#if defined(STSE_CONF_USE_HOST_KEY_ESTABLISHMENT) ||                      \
    defined(STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED) ||               \
    defined(STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED) || \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT) ||                 \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT_AUTHENTICATED) ||   \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED) ||          \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED)

stse_ReturnCode_t stse_platform_ecc_ecdh(
    stse_ecc_key_type_t key_type,
    const PLAT_UI8 *pPubKey,
    const PLAT_UI8 *pPrivKey,
    PLAT_UI8 *pSharedSecret) {
    mbedtls_ecp_keypair keypair;
    mbedtls_ecp_point Q;
    mbedtls_ecp_point P;
    mbedtls_ecp_group_id grp_id = stse_platform_get_mbedtls_group_id(key_type);
    mbedtls_ecp_group *pGrp = &keypair.MBEDTLS_PRIVATE(grp);
    PLAT_UI8 point[STSE_PLATFORM_ECC_MAX_POINT_SIZE];
    size_t coordinate_size = 0u;
    size_t length = 0u;
    int ret;

    if ((pPubKey == NULL) || (pPrivKey == NULL) || (pSharedSecret == NULL) ||
        (key_type >= STSE_ECC_KT_INVALID) || (grp_id == MBEDTLS_ECP_DP_NONE)) {
        return STSE_PLATFORM_INVALID_PARAMETER;
    }

    mbedtls_ecp_keypair_init(&keypair);
    mbedtls_ecp_point_init(&Q);
    mbedtls_ecp_point_init(&P);

    ret = mbedtls_ecp_group_load(pGrp, grp_id);
    if (ret == 0) {
        coordinate_size = stse_platform_get_coordinate_size(pGrp);
        mbedtls_ecp_group_free(pGrp);
        ret = mbedtls_ecp_read_key(grp_id, &keypair, pPrivKey, coordinate_size);
    }
    if (ret == 0) {
        ret = stse_platform_read_public_key(pGrp, &Q, pPubKey);
    }

    /* - Shared point P = d.Q */
    if (ret == 0) {
        ret = mbedtls_ecp_mul(pGrp, &P, &keypair.MBEDTLS_PRIVATE(d), &Q, stse_platform_ecc_rng, NULL);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(pGrp, &P, MBEDTLS_ECP_PF_UNCOMPRESSED, &length, point, sizeof(point));
    }
    if (ret == 0) {
        if (mbedtls_ecp_get_type(pGrp) == MBEDTLS_ECP_TYPE_MONTGOMERY) {
            /* X25519 shared secret : 32-byte little-endian u-coordinate */
            memcpy(pSharedSecret, point, length);
        } else {
            /* Same output as the STM32 Cryptographic library port : X | Y of the shared point */
            memcpy(pSharedSecret, &point[1], length - 1u);
        }
    }

    mbedtls_ecp_point_free(&P);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_keypair_free(&keypair);
    mbedtls_platform_zeroize(point, sizeof(point));

    if (ret != 0) {
        return STSE_PLATFORM_ECC_ECDH_ERROR;
    }

    return STSE_OK;
}
#endif /* STSE_CONF_USE_HOST_KEY_ESTABLISHMENT) || STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED) ||
			STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED || STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT) ||
			STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT_AUTHENTICATED || STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED ||
			STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED */

#else /* STSE_PLATFORM_ECC_ENABLED */

stse_ReturnCode_t stse_platform_ecc_verify(
    stse_ecc_key_type_t key_type,
    const PLAT_UI8 *pPubKey,
    PLAT_UI8 *pDigest,
    PLAT_UI16 digestLen,
    PLAT_UI8 *pSignature) {
    (void)key_type;
    (void)pPubKey;
    (void)pDigest;
    (void)digestLen;
    (void)pSignature;
    return STSE_PLATFORM_ECC_VERIFY_ERROR;
}

stse_ReturnCode_t stse_platform_ecc_generate_key_pair(
    stse_ecc_key_type_t key_type,
    PLAT_UI8 *pPrivKey,
    PLAT_UI8 *pPubKey) {
    (void)key_type;
    (void)pPrivKey;
    (void)pPubKey;
    return STSE_PLATFORM_ECC_GENERATE_KEY_PAIR_ERROR;
}

#endif /* STSE_PLATFORM_ECC_ENABLED */

#if defined(STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED) ||               \
    defined(STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED) || \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED) ||          \
    defined(STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED)

#if !defined(MBEDTLS_NIST_KW_C)
#error "STSE wrapped key provisioning requires MBEDTLS_NIST_KW_C"
#endif

stse_ReturnCode_t stse_platform_nist_kw_encrypt(PLAT_UI8 *pPayload, PLAT_UI32 payload_length,
                                                PLAT_UI8 *pKey, PLAT_UI8 key_length,
                                                PLAT_UI8 *pOutput, PLAT_UI32 *pOutput_length) {
    mbedtls_nist_kw_context kw_ctx;
    size_t output_length = 0u;
    int ret;

    if ((pPayload == NULL) || (pKey == NULL) || (pOutput == NULL) || (pOutput_length == NULL)) {
        return STSE_PLATFORM_KEYWRAP_ERROR;
    }

    /* - AES key wrap (RFC 3394, default IV 0xA6A6A6A6A6A6A6A6) */
    mbedtls_nist_kw_init(&kw_ctx);
    ret = mbedtls_nist_kw_setkey(&kw_ctx, MBEDTLS_CIPHER_ID_AES, pKey, (unsigned int)key_length * 8u, 1);
    if (ret == 0) {
        ret = mbedtls_nist_kw_wrap(&kw_ctx, MBEDTLS_KW_MODE_KW, pPayload, payload_length,
                                   pOutput, &output_length, *pOutput_length);
    }
    mbedtls_nist_kw_free(&kw_ctx);

    if (ret != 0) {
        return STSE_PLATFORM_KEYWRAP_ERROR;
    }

    *pOutput_length = (PLAT_UI32)output_length;

    return STSE_OK;
}
#endif /* STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED || STSE_CONF_USE_HOST_KEY_PROVISIONING_WRAPPED_AUTHENTICATED ||
			STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED || STSE_CONF_USE_SYMMETRIC_KEY_PROVISIONING_WRAPPED_AUTHENTICATED */
