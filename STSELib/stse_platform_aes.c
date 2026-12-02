/******************************************************************************
 * \file	stse_platform_aes.c
 * \brief   STSecureElement AES cryptographic platform file (mbedTLS)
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

#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include "stse_conf.h"
#include "stselib.h"

#define STSE_PLATFORM_AES_BLOCK_SIZE 16u

#if defined(STSE_CONF_USE_HOST_KEY_ESTABLISHMENT) || defined(STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT) || defined(STSE_CONF_USE_HOST_SESSION)

#if !defined(MBEDTLS_CMAC_C) || !defined(MBEDTLS_AES_C)
#error "STSE host session / key establishment requires MBEDTLS_AES_C and MBEDTLS_CMAC_C"
#endif

static mbedtls_cipher_context_t stse_platform_cmac_ctx;
static PLAT_UI16 stse_platform_cmac_tag_size;

static const mbedtls_cipher_info_t *stse_platform_get_aes_ecb_info(PLAT_UI16 key_length) {
    switch (key_length) {
    case 16u:
        return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
    case 24u:
        return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_192_ECB);
    case 32u:
        return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_ECB);
    default:
        return NULL;
    }
}

stse_ReturnCode_t stse_platform_aes_cmac_init(const PLAT_UI8 *pKey,
                                              PLAT_UI16 key_length,
                                              PLAT_UI16 exp_tag_size) {
    const mbedtls_cipher_info_t *pCipher_info = stse_platform_get_aes_ecb_info(key_length);

    if ((pKey == NULL) || (pCipher_info == NULL) ||
        (exp_tag_size == 0u) || (exp_tag_size > STSE_PLATFORM_AES_BLOCK_SIZE)) {
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    /* - Set CMAC context and key */
    mbedtls_cipher_init(&stse_platform_cmac_ctx);
    if ((mbedtls_cipher_setup(&stse_platform_cmac_ctx, pCipher_info) != 0) ||
        (mbedtls_cipher_cmac_starts(&stse_platform_cmac_ctx, pKey, (size_t)key_length * 8u) != 0)) {
        mbedtls_cipher_free(&stse_platform_cmac_ctx);
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    /* - Set Tag length (STSAFE uses truncated CMAC tags) */
    stse_platform_cmac_tag_size = exp_tag_size;

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cmac_append(PLAT_UI8 *pInput,
                                                PLAT_UI16 lenght) {
    if (mbedtls_cipher_cmac_update(&stse_platform_cmac_ctx, pInput, lenght) != 0) {
        mbedtls_cipher_free(&stse_platform_cmac_ctx);
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cmac_compute_finish(PLAT_UI8 *pTag, PLAT_UI8 *pTagLen) {
    PLAT_UI8 full_tag[STSE_PLATFORM_AES_BLOCK_SIZE];
    int ret;

    ret = mbedtls_cipher_cmac_finish(&stse_platform_cmac_ctx, full_tag);
    mbedtls_cipher_free(&stse_platform_cmac_ctx);

    if ((ret != 0) || (pTag == NULL) || (pTagLen == NULL)) {
        mbedtls_platform_zeroize(full_tag, sizeof(full_tag));
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    memcpy(pTag, full_tag, stse_platform_cmac_tag_size);
    *pTagLen = (PLAT_UI8)stse_platform_cmac_tag_size;
    mbedtls_platform_zeroize(full_tag, sizeof(full_tag));

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cmac_verify_finish(PLAT_UI8 *pTag) {
    PLAT_UI8 full_tag[STSE_PLATFORM_AES_BLOCK_SIZE];
    int ret;

    ret = mbedtls_cipher_cmac_finish(&stse_platform_cmac_ctx, full_tag);
    mbedtls_cipher_free(&stse_platform_cmac_ctx);

    if ((ret != 0) || (pTag == NULL) ||
        (mbedtls_ct_memcmp(full_tag, pTag, stse_platform_cmac_tag_size) != 0)) {
        mbedtls_platform_zeroize(full_tag, sizeof(full_tag));
        return STSE_PLATFORM_AES_CMAC_VERIFY_ERROR;
    }

    mbedtls_platform_zeroize(full_tag, sizeof(full_tag));

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cmac_compute(const PLAT_UI8 *pPayload,
                                                 PLAT_UI16 payload_length,
                                                 const PLAT_UI8 *pKey,
                                                 PLAT_UI16 key_length,
                                                 PLAT_UI16 exp_tag_size,
                                                 PLAT_UI8 *pTag,
                                                 PLAT_UI16 *pTag_length) {
    const mbedtls_cipher_info_t *pCipher_info = stse_platform_get_aes_ecb_info(key_length);
    PLAT_UI8 full_tag[STSE_PLATFORM_AES_BLOCK_SIZE];

    if ((pKey == NULL) || (pTag == NULL) || (pTag_length == NULL) || (pCipher_info == NULL) ||
        (exp_tag_size == 0u) || (exp_tag_size > STSE_PLATFORM_AES_BLOCK_SIZE)) {
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    if (mbedtls_cipher_cmac(pCipher_info, pKey, (size_t)key_length * 8u,
                            pPayload, payload_length, full_tag) != 0) {
        mbedtls_platform_zeroize(full_tag, sizeof(full_tag));
        return STSE_PLATFORM_AES_CMAC_COMPUTE_ERROR;
    }

    memcpy(pTag, full_tag, exp_tag_size);
    *pTag_length = exp_tag_size;
    mbedtls_platform_zeroize(full_tag, sizeof(full_tag));

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cmac_verify(const PLAT_UI8 *pPayload,
                                                PLAT_UI16 payload_length,
                                                const PLAT_UI8 *pKey,
                                                PLAT_UI16 key_length,
                                                const PLAT_UI8 *pTag,
                                                PLAT_UI16 tag_length) {
    const mbedtls_cipher_info_t *pCipher_info = stse_platform_get_aes_ecb_info(key_length);
    PLAT_UI8 full_tag[STSE_PLATFORM_AES_BLOCK_SIZE];
    stse_ReturnCode_t ret = STSE_OK;

    if ((pKey == NULL) || (pTag == NULL) || (pCipher_info == NULL) ||
        (tag_length == 0u) || (tag_length > STSE_PLATFORM_AES_BLOCK_SIZE)) {
        return STSE_PLATFORM_AES_CMAC_VERIFY_ERROR;
    }

    /* - Perform CMAC verification */
    if ((mbedtls_cipher_cmac(pCipher_info, pKey, (size_t)key_length * 8u,
                             pPayload, payload_length, full_tag) != 0) ||
        (mbedtls_ct_memcmp(full_tag, pTag, tag_length) != 0)) {
        ret = STSE_PLATFORM_AES_CMAC_VERIFY_ERROR;
    }

    mbedtls_platform_zeroize(full_tag, sizeof(full_tag));

    return ret;
}
#endif /* STSE_CONF_USE_HOST_KEY_ESTABLISHMENT || STSE_CONF_USE_SYMMETRIC_KEY_ESTABLISHMENT || STSE_CONF_USE_HOST_SESSION */

#if defined(STSE_CONF_USE_HOST_KEY_ESTABLISHMENT) || defined(STSE_CONF_USE_HOST_SESSION)

#if !defined(MBEDTLS_CIPHER_MODE_CBC)
#error "STSE host session / host key establishment requires MBEDTLS_CIPHER_MODE_CBC"
#endif

stse_ReturnCode_t stse_platform_aes_cbc_enc(const PLAT_UI8 *pPlaintext,
                                            PLAT_UI16 plaintext_length,
                                            PLAT_UI8 *pInitial_value,
                                            const PLAT_UI8 *pKey,
                                            PLAT_UI16 key_length,
                                            PLAT_UI8 *pEncryptedtext,
                                            PLAT_UI16 *pEncryptedtext_length) {
    mbedtls_aes_context aes_ctx;
    PLAT_UI8 iv[STSE_PLATFORM_AES_BLOCK_SIZE];
    int ret;

    if ((pPlaintext == NULL) || (pInitial_value == NULL) || (pKey == NULL) ||
        (pEncryptedtext == NULL) || (pEncryptedtext_length == NULL) ||
        ((plaintext_length % STSE_PLATFORM_AES_BLOCK_SIZE) != 0u) || (*pEncryptedtext_length < plaintext_length)) {
        return STSE_PLATFORM_AES_CBC_ENCRYPT_ERROR;
    }

    /* - Work on a copy of the IV (mbedTLS updates it in place) */
    memcpy(iv, pInitial_value, sizeof(iv));

    /*- Perform AES CBC Encryption */
    mbedtls_aes_init(&aes_ctx);
    ret = mbedtls_aes_setkey_enc(&aes_ctx, pKey, (unsigned int)key_length * 8u);
    if (ret == 0) {
        ret = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_ENCRYPT, plaintext_length, iv, pPlaintext, pEncryptedtext);
    }
    mbedtls_aes_free(&aes_ctx);

    /*- Verify AES CBC Encryption status */
    if (ret != 0) {
        return STSE_PLATFORM_AES_CBC_ENCRYPT_ERROR;
    }

    *pEncryptedtext_length = plaintext_length;

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_cbc_dec(const PLAT_UI8 *pEncryptedtext,
                                            PLAT_UI16 encryptedtext_length,
                                            PLAT_UI8 *pInitial_value,
                                            const PLAT_UI8 *pKey,
                                            PLAT_UI16 key_length,
                                            PLAT_UI8 *pPlaintext,
                                            PLAT_UI16 *pPlaintext_length) {
    mbedtls_aes_context aes_ctx;
    PLAT_UI8 iv[STSE_PLATFORM_AES_BLOCK_SIZE];
    int ret;

    if ((pEncryptedtext == NULL) || (pInitial_value == NULL) || (pKey == NULL) ||
        (pPlaintext == NULL) || (pPlaintext_length == NULL) ||
        ((encryptedtext_length % STSE_PLATFORM_AES_BLOCK_SIZE) != 0u) || (*pPlaintext_length < encryptedtext_length)) {
        return STSE_PLATFORM_AES_CBC_DECRYPT_ERROR;
    }

    /* - Work on a copy of the IV (mbedTLS updates it in place) */
    memcpy(iv, pInitial_value, sizeof(iv));

    /*- Perform AES CBC decryption */
    mbedtls_aes_init(&aes_ctx);
    ret = mbedtls_aes_setkey_dec(&aes_ctx, pKey, (unsigned int)key_length * 8u);
    if (ret == 0) {
        ret = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_DECRYPT, encryptedtext_length, iv, pEncryptedtext, pPlaintext);
    }
    mbedtls_aes_free(&aes_ctx);

    /*- Verify AES CBC decrypt return */
    if (ret != 0) {
        return STSE_PLATFORM_AES_CBC_DECRYPT_ERROR;
    }

    *pPlaintext_length = encryptedtext_length;

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_ecb_enc(const PLAT_UI8 *pPlaintext,
                                            PLAT_UI16 plaintext_length,
                                            const PLAT_UI8 *pKey,
                                            PLAT_UI16 key_length,
                                            PLAT_UI8 *pEncryptedtext,
                                            PLAT_UI16 *pEncryptedtext_length) {
    mbedtls_aes_context aes_ctx;
    PLAT_UI16 offset;
    int ret;

    if ((pPlaintext == NULL) || (pKey == NULL) || (pEncryptedtext == NULL) || (pEncryptedtext_length == NULL) ||
        ((plaintext_length % STSE_PLATFORM_AES_BLOCK_SIZE) != 0u) || (*pEncryptedtext_length < plaintext_length)) {
        return STSE_PLATFORM_AES_ECB_ENCRYPT_ERROR;
    }

    /*- Perform AES ECB Encryption (block by block) */
    mbedtls_aes_init(&aes_ctx);
    ret = mbedtls_aes_setkey_enc(&aes_ctx, pKey, (unsigned int)key_length * 8u);
    for (offset = 0u; (ret == 0) && (offset < plaintext_length); offset += STSE_PLATFORM_AES_BLOCK_SIZE) {
        ret = mbedtls_aes_crypt_ecb(&aes_ctx, MBEDTLS_AES_ENCRYPT, &pPlaintext[offset], &pEncryptedtext[offset]);
    }
    mbedtls_aes_free(&aes_ctx);

    /*- Verify AES ECB Encryption status */
    if (ret != 0) {
        return STSE_PLATFORM_AES_ECB_ENCRYPT_ERROR;
    }

    *pEncryptedtext_length = plaintext_length;

    return STSE_OK;
}

stse_ReturnCode_t stse_platform_aes_ecb_dec(const PLAT_UI8 *pEncryptedtext,
                                            PLAT_UI16 encryptedtext_length,
                                            const PLAT_UI8 *pKey,
                                            PLAT_UI16 key_length,
                                            PLAT_UI8 *pPlaintext,
                                            PLAT_UI16 *pPlaintext_length) {
    mbedtls_aes_context aes_ctx;
    PLAT_UI16 offset;
    int ret;

    if ((pEncryptedtext == NULL) || (pKey == NULL) || (pPlaintext == NULL) || (pPlaintext_length == NULL) ||
        ((encryptedtext_length % STSE_PLATFORM_AES_BLOCK_SIZE) != 0u) || (*pPlaintext_length < encryptedtext_length)) {
        return STSE_PLATFORM_AES_ECB_DECRYPT_ERROR;
    }

    /*- Perform AES ECB decryption (block by block) */
    mbedtls_aes_init(&aes_ctx);
    ret = mbedtls_aes_setkey_dec(&aes_ctx, pKey, (unsigned int)key_length * 8u);
    for (offset = 0u; (ret == 0) && (offset < encryptedtext_length); offset += STSE_PLATFORM_AES_BLOCK_SIZE) {
        ret = mbedtls_aes_crypt_ecb(&aes_ctx, MBEDTLS_AES_DECRYPT, &pEncryptedtext[offset], &pPlaintext[offset]);
    }
    mbedtls_aes_free(&aes_ctx);

    /*- Verify AES ECB decrypt return */
    if (ret != 0) {
        return STSE_PLATFORM_AES_ECB_DECRYPT_ERROR;
    }

    *pPlaintext_length = encryptedtext_length;

    return STSE_OK;
}
#endif /* STSE_CONF_USE_HOST_KEY_ESTABLISHMENT || STSE_CONF_USE_HOST_SESSION */
