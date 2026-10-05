/**
 * @file siv.c
 * @brief Synthetic Initialization Vector (SIV)
 *
 * @section License
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (C) 2010-2026 Oryx Embedded SARL. All rights reserved.
 *
 * This file is part of CycloneCRYPTO Open.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 * @section Description
 *
 * SIV (Synthetic Initialization Vector) is an authenticated encryption
 * algorithm designed to provide nonce misuse resistance. Refer to RFC 5297
 * for more details
 *
 * @author Oryx Embedded SARL (www.oryx-embedded.com)
 * @version 2.6.8
 **/

//Switch to the appropriate trace level
#define TRACE_LEVEL CRYPTO_TRACE_LEVEL

//Dependencies
#include "core/crypto.h"
#include "core/crypto_mem.h"
#include "aead/siv.h"
#include "mac/cmac.h"
#include "cipher_modes/ctr.h"
#include "debug.h"

//Check crypto library configuration
#if (SIV_SUPPORT == ENABLED)


/**
 * @brief Authenticated encryption using SIV
 * @param[in] cipher Cipher algorithm
 * @param[in] k Pointer to the secret key
 * @param[in] kLen Length of the secret key
 * @param[in] adFrags Vector of associated data
 * @param[in] adNumFrags Number of components in the vector of associated data
 * @param[in] p Plaintext to be encrypted
 * @param[out] c Ciphertext resulting from the encryption
 * @param[in] length Total number of data bytes to be encrypted
 * @param[out] v Synthetic IV (16 bytes)
 * @return Error code
 **/

error_t sivEncrypt(const CipherAlgo *cipher, const uint8_t *k, size_t kLen,
   const DataFrag *adFrags, uint_t adNumFrags, const uint8_t *p, uint8_t *c,
   size_t length, uint8_t *v)
{
   error_t error;
   const uint8_t *k1;
   const uint8_t *k2;
   uint8_t q[16];
   CipherContext cipherContext;

   //Check parameters
   if(cipher == NULL || k == NULL || v == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if(adFrags == NULL && adNumFrags != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if((p == NULL || c == NULL) && length != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //SIV supports only symmetric block ciphers whose block size is 128 bits
   if(cipher->type != CIPHER_ALGO_TYPE_BLOCK || cipher->blockSize != 16)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //SIV takes as input a key K of length 256, 384, or 512 bits
   if(kLen != 32 && kLen != 48 && kLen != 64)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The number of components in the vector is not greater than 126 (refer to
   //RFC 5297, section 2.6)
   if(adNumFrags > 126)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The key is split into equal halves. K1 is used for S2V and K2 is used
   //for CTR
   kLen /= 2;
   k1 = k;
   k2 = k + kLen;

   //K2 is used for CTR
   error = cipher->init(&cipherContext, k2, kLen);

   //Check status code
   if(!error)
   {
      //Compute V = S2V(K1, AD, P)
      error = s2v(cipher, k1, kLen, adFrags, adNumFrags, p, length, v);

      //Check status code
      if(!error)
      {
         //The output of S2V is a synthetic IV that represents the initial
         //counter to CTR
         osMemcpy(q, v, 16);

         //The 31st and 63rd bit (where the rightmost bit is the 0th) of the
         //counter are zeroed out just prior to being used by CTR for
         //optimization purposes
         q[8] &= 0x7F;
         q[12] &= 0x7F;

         //Encrypt plaintext
         error = ctrEncrypt(cipher, &cipherContext, 128, q, p, c, length);
      }

      //Release cipher context
      cipher->deinit(&cipherContext);
   }

   //Return status code
   return error;
}


/**
 * @brief Authenticated decryption using SIV
 * @param[in] cipher Cipher algorithm
 * @param[in] k Pointer to the secret key
 * @param[in] kLen Length of the secret key
 * @param[in] adFrags Vector of associated data
 * @param[in] adNumFrags Number of components in the vector of associated data
 * @param[in] c Ciphertext to be decrypted
 * @param[out] p Plaintext resulting from the decryption
 * @param[in] length Total number of data bytes to be decrypted
 * @param[in] v Synthetic IV (16 bytes)
 * @return Error code
 **/

error_t sivDecrypt(const CipherAlgo *cipher, const uint8_t *k, size_t kLen,
   const DataFrag *adFrags, uint_t adNumFrags, const uint8_t *c, uint8_t *p,
   size_t length, const uint8_t *v)
{
   error_t error;
   const uint8_t *k1;
   const uint8_t *k2;
   uint8_t q[16];
   uint8_t t[16];
   CipherContext cipherContext;

   //Check parameters
   if(cipher == NULL || k == NULL || v == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if(adFrags == NULL && adNumFrags != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if((c == NULL || p == NULL) && length != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //SIV supports only symmetric block ciphers whose block size is 128 bits
   if(cipher->type != CIPHER_ALGO_TYPE_BLOCK || cipher->blockSize != 16)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //SIV takes as input a key K of length 256, 384, or 512 bits
   if(kLen != 32 && kLen != 48 && kLen != 64)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The number of components in the vector is not greater than 126 (refer to
   //RFC 5297, section 2.7)
   if(adNumFrags > 126)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The key is split into equal halves. K1 is used for S2V and K2 is used
   //for CTR
   kLen /= 2;
   k1 = k;
   k2 = k + kLen;

   //K2 is used for CTR
   error = cipher->init(&cipherContext, k2, kLen);

   //Check status code
   if(!error)
   {
      //The synthetic IV represents the initial counter to CTR
      osMemcpy(q, v, 16);

      //The 31st and 63rd bit (where the rightmost bit is the 0th) of the
      //counter are zeroed out just prior to being used by CTR for
      //optimization purposes
      q[8] &= 0x7F;
      q[12] &= 0x7F;

      //Decrypt ciphertext
      error = ctrDecrypt(cipher, &cipherContext, 128, q, c, p, length);

      //Check status code
      if(!error)
      {
         //T = S2V(K1, AD1, ..., ADn, P)
         error = s2v(cipher, k1, kLen, adFrags, adNumFrags, p, length, t);
      }

      //Check status code
      if(!error)
      {
         //The calculated synthetic IV is bitwise compared to the received IV.
         //The message is authenticated if and only if the IVs match
         if(cryptoCompMem(t, v, 16) != 0)
         {
            error = ERROR_INVALID_TAG;
         }
      }

      //Release cipher context
      cipher->deinit(&cipherContext);

      //If decryption or tag verification fails, the decrypted message must
      //not be given as output. The output buffer is overwritten with zeros
      //before the function returns
      if(error)
      {
         cryptoZeroizeMem(p, length);
      }
   }

   //Return status code
   return error;
}


/**
 * @brief S2V operation
 * @param[in] cipher Cipher algorithm
 * @param[in] k Pointer to the S2V key
 * @param[in] kLen Length of the S2V key
 * @param[in] adFrags Vector of associated data
 * @param[in] adNumFrags Number of components in the vector of associated data
 * @param[in] p Payload data
 * @param[in] pLen Length of the payload data
 * @param[out] v synthetic IV
 * @return Error code
 **/

error_t s2v(const CipherAlgo *cipher, const uint8_t *k, size_t kLen,
   const DataFrag *adFrags, uint_t adNumFrags, const uint8_t *p, size_t pLen,
   uint8_t *v)
{
   error_t error;
   uint_t i;
   uint8_t d[16];
   uint8_t t[16];
   CmacContext cmacContext;

   //The S2V operation is bootstrapped by performing CMAC on a 128-bit string
   //of zeros
   osMemset(t, 0, 16);

   //Initialize CMAC computation
   error = cmacInit(&cmacContext, cipher, k, kLen);

   //Check status code
   if(!error)
   {
      //Compute D = AES-CMAC(K, <zero>)
      cmacUpdate(&cmacContext, t, 16);
      cmacFinal(&cmacContext, d, 16);

      //Process the vector of associated data
      for(i = 0; i < adNumFrags; i++)
      {
         //Perform doubling
         cmacMul(d, d, 16, 0x87);

         //Compute AES-CMAC(K, Si)
         cmacReset(&cmacContext);
         cmacUpdate(&cmacContext, adFrags[i].buffer, adFrags[i].length);
         cmacFinal(&cmacContext, t, 16);

         //Compute D = dbl(D) xor AES-CMAC(K, Si)
         cmacXorBlock(d, d, t, 16);
      }

      //Initialize CMAC computation
      cmacReset(&cmacContext);

      //If the length of the final string is less than 128 bits, the output of
      //the double/xor chain is doubled once more and it is xored with the final
      //string padded using the padding function pad(X)
      if(pLen < 16)
      {
         //Perform doubling
         cmacMul(t, d, 16, 0x87);

         //Calcuate T = dbl(D) xor pad(Sn)
         cmacXorBlock(t, t, p, pLen);
         t[pLen] ^= 0x80;
      }
      else
      {
         //Update CMAC computation
         cmacUpdate(&cmacContext, p, pLen - 16);

         //Calculate T = Sn xorend D
         cmacXorBlock(t, p + pLen - 16, d, 16);
      }

      //That result is input to a final CMAC operation to produce the output V
      cmacUpdate(&cmacContext, t, 16);
      cmacFinal(&cmacContext, v, 16);

      //Release CMAC context
      cmacDeinit(&cmacContext);
   }

   //Erase working state
   cryptoZeroizeMem(d, sizeof(d));
   cryptoZeroizeMem(t, sizeof(t));

   //Return status code
   return error;
}

#endif
