/******************************************************************************
 * \file	stse_platform_crypto_init.c
 * \brief   STSecureElement cryptographic platform file (mbedTLS)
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

#include "mbedtls/build_info.h"
#include "stse_conf.h"
#include "stselib.h"

stse_ReturnCode_t stse_platform_crypto_init(void) {
    /* - mbedTLS legacy crypto API used by this platform needs no global initialization.
     *   PSA Crypto (psa_crypto_init) is initialized by the application when it uses it. */
    return STSE_OK;
}
