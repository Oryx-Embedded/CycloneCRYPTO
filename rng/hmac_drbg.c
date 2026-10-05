/**
 * @file hmac_drbg.c
 * @brief HMAC_DRBG pseudorandom number generator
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
 * @author Oryx Embedded SARL (www.oryx-embedded.com)
 * @version 2.6.8
 **/

//Switch to the appropriate trace level
#define TRACE_LEVEL CRYPTO_TRACE_LEVEL

//Dependencies
#include "core/crypto.h"
#include "core/crypto_mem.h"
#include "rng/hmac_drbg.h"
#include "debug.h"

//Check crypto library configuration
#if (HMAC_DRBG_SUPPORT == ENABLED)

//Common interface for PRNG algorithms
const PrngAlgo hmacDrbgPrngAlgo =
{
   "HMAC_DRBG",
   sizeof(HmacDrbgContext),
   (PrngAlgoInit) NULL,
   (PrngAlgoSeed) hmacDrbgSeed,
   (PrngAlgoReseed) hmacDrbgReseed,
   (PrngAlgoGenerate) hmacDrbgGenerate,
   (PrngAlgoDeinit) hmacDrbgDeinit
};


/**
 * @brief Initialize PRNG context
 * @param[in] context Pointer to the HMAC_DRBG context to initialize
 * @param[in] hashAlgo Approved hash function
 * @return Error code
 **/

error_t hmacDrbgInit(HmacDrbgContext *context, const HashAlgo *hashAlgo)
{
   //Check parameters
   if(context == NULL || hashAlgo == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //Clear the internal state
   osMemset(context, 0, sizeof(HmacDrbgContext));

   //Create a mutex to prevent simultaneous access to the PRNG state
   if(!osCreateMutex(&context->mutex))
   {
      //Failed to create mutex
      return ERROR_OUT_OF_RESOURCES;
   }

   //HMAC_DRBG uses multiple occurrences of an approved keyed hash function,
   //which is based on an approved hash function
   context->hashAlgo = hashAlgo;

   //Determine the security strength (refer to SP 800-57, section 5.6.1.2)
   if(hashAlgo->digestSize <= 20)
   {
      context->securityStrength = 16;
   }
   else if(hashAlgo->digestSize <= 28)
   {
      context->securityStrength = 24;
   }
   else
   {
      context->securityStrength = 32;
   }

   //Successful initialization
   return NO_ERROR;
}


/**
 * @brief Seed the PRNG state
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] seed String of bits obtained from the randomness source
 * @param[in] length Length of the string, in bytes
 * @return Error code
 **/

error_t hmacDrbgSeed(HmacDrbgContext *context, const uint8_t *seed,
   size_t length)
{
   //Seeding process
   return hmacDrbgSeedEx(context, seed, length, NULL, 0, NULL, 0);
}


/**
 * @brief Seed the PRNG state (with nonce and personalization string)
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] entropyInput String of bits obtained from the randomness source
 * @param[in] entropyInputLen Length of the string, in bytes
 * @param[in] nonce Nonce
 * @param[in] nonceLen Length of the nonce, in bytes
 * @param[in] personalizationString Personalization string received from the
 *   consuming application
 * @param[in] personalizationStringLen Length of the personalization string,
 *   in bytes
 * @return Error code
 **/

error_t hmacDrbgSeedEx(HmacDrbgContext *context, const uint8_t *entropyInput,
   size_t entropyInputLen, const uint8_t *nonce, size_t nonceLen,
   const uint8_t *personalizationString, size_t personalizationStringLen)
{
   error_t error;
   size_t outLen;
   DataFrag seedMaterialFrags[3];

   //Check parameters
   if(context == NULL || entropyInput == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The nonce parameter is optional
   if(nonce == NULL && nonceLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The personalization_string parameter is optional
   if(personalizationString == NULL && personalizationStringLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //HMAC_DRBG uses multiple occurrences of an approved keyed hash function,
   //which is based on an approved hash function
   if(context->hashAlgo == NULL)
   {
      return ERROR_PRNG_NOT_READY;
   }

   //The entropy input shall have entropy that is equal to or greater than the
   //security strength of the instantiation
   if(entropyInputLen < context->securityStrength)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //If an implementation utilizes a nonce in the construction of a seed during
   //instantiation, the length of the nonce shall be at least half the maximum
   //security strength supported. Per allowances in SP 800-90A, the length of a
   //nonce may be less than 1/2 the maximum security strength supported as long
   //as the entropy input length + the nonce length >= 3/2 security strength
   if((entropyInputLen + nonceLen) < (3 * context->securityStrength / 2))
   {
      return ERROR_INVALID_PARAMETER;
   }

   //Acquire exclusive access to the PRNG state
   osAcquireMutex(&context->mutex);

   //Determine the output block length
   outLen = context->hashAlgo->digestSize;

   //Let seed_material = entropy_input || nonce || personalization_string
   seedMaterialFrags[0].buffer = entropyInput;
   seedMaterialFrags[0].length = entropyInputLen;
   seedMaterialFrags[1].buffer = nonce;
   seedMaterialFrags[1].length = nonceLen;
   seedMaterialFrags[2].buffer = personalizationString;
   seedMaterialFrags[2].length = personalizationStringLen;

   //Set Key = 0x00 00...00
   osMemset(context->k, 0x00, outLen);
   //V = 0x01 01...01
   osMemset(context->v, 0x01, outLen);

   //Compute (Key, V) = HMAC_DRBG_Update(seed_material, Key, V)
   error = hmacDrbgUpdate(context, seedMaterialFrags,
      arraysize(seedMaterialFrags));

   //Check status code
   if(!error)
   {
      //Initialize reseed_counter
      context->reseedCounter = 1;
   }
   else
   {
      //The DRBG is left uninstantiated
      context->reseedCounter = 0;
   }

   //Release exclusive access to the PRNG state
   osReleaseMutex(&context->mutex);

   //Return status code
   return error;
}


/**
 * @brief Reseed the PRNG state
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] seed String of bits obtained from the randomness source
 * @param[in] length Length of the string, in bytes
 * @return Error code
 **/

error_t hmacDrbgReseed(HmacDrbgContext *context, const uint8_t *seed,
   size_t length)
{
   //Reseeding process
   return hmacDrbgReseedEx(context, seed, length, NULL, 0);
}


/**
 * @brief Reseed the PRNG state (with additional input)
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] entropyInput String of bits obtained from the randomness source
 * @param[in] entropyInputLen Length of the string, in bytes
 * @param[in] additionalInput Additional input string received from the
 *   consuming application
 * @param[in] additionalInputLen Length of the additional input string, in bytes
 * @return Error code
 **/

error_t hmacDrbgReseedEx(HmacDrbgContext *context, const uint8_t *entropyInput,
   size_t entropyInputLen, const uint8_t *additionalInput,
   size_t additionalInputLen)
{
   error_t error;
   DataFrag seedMaterialFrags[2];

   //Check parameters
   if(context == NULL || entropyInput == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The additional_input parameter is optional
   if(additionalInput == NULL && additionalInputLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //HMAC_DRBG uses multiple occurrences of an approved keyed hash function,
   //which is based on an approved hash function
   if(context->hashAlgo == NULL)
   {
      return ERROR_PRNG_NOT_READY;
   }

   //Check whether the DRBG has been properly instantiated
   if(context->reseedCounter == 0)
   {
      return ERROR_PRNG_NOT_READY;
   }

   //The entropy input shall have entropy that is equal to or greater than the
   //security strength of the instantiation
   if(entropyInputLen < context->securityStrength)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //Acquire exclusive access to the PRNG state
   osAcquireMutex(&context->mutex);

   //Let seed_material = entropy_input || additional_input
   seedMaterialFrags[0].buffer = entropyInput;
   seedMaterialFrags[0].length = entropyInputLen;
   seedMaterialFrags[1].buffer = additionalInput;
   seedMaterialFrags[1].length = additionalInputLen;

   //Compute (Key, V) = HMAC_DRBG_Update(seed_material, Key, V)
   error = hmacDrbgUpdate(context, seedMaterialFrags,
      arraysize(seedMaterialFrags));

   //Check status code
   if(!error)
   {
      //Initialize reseed_counter
      context->reseedCounter = 1;
   }
   else
   {
      //The DRBG is left uninstantiated
      context->reseedCounter = 0;
   }

   //Release exclusive access to the PRNG state
   osReleaseMutex(&context->mutex);

   //Return status code
   return error;
}


/**
 * @brief Generate pseudorandom data
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[out] output Buffer where to store the pseudorandom bytes
 * @param[in] length Requested number of bytes
 * @return Error code
 **/

error_t hmacDrbgGenerate(HmacDrbgContext *context, uint8_t *output,
   size_t length)
{
   //Generation process
   return hmacDrbgGenerateEx(context, NULL, 0, output, length);
}


/**
 * @brief Generate pseudorandom data (with additional input)
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] additionalInput Additional input string received from the
 *   consuming application
 * @param[in] additionalInputLen Length of the additional input string, in bytes
 * @param[out] output Buffer where to store the pseudorandom bytes
 * @param[in] outputLen Requested number of bytes
 * @return Error code
 **/

error_t hmacDrbgGenerateEx(HmacDrbgContext *context,
   const uint8_t *additionalInput, size_t additionalInputLen, uint8_t *output,
   size_t outputLen)
{
   error_t error;
   size_t n;
   size_t outLen;
   DataFrag providedDataFrags[1];
   HmacContext *hmacContext;

   //Check parameters
   if(context == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The additional_input parameter is optional
   if(additionalInput == NULL && additionalInputLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //HMAC_DRBG uses multiple occurrences of an approved keyed hash function,
   //which is based on an approved hash function
   if(context->hashAlgo == NULL)
   {
      return ERROR_PRNG_NOT_READY;
   }

   //A DRBG shall be instantiated prior to the generation of pseudorandom bits
   if(context->reseedCounter == 0)
   {
      return ERROR_PRNG_NOT_READY;
   }

   //If reseed_counter > reseed_interval, then return an indication that a
   //reseed is required
   if(context->reseedCounter > HMAC_DRBG_MAX_RESEED_INTERVAL)
   {
      return ERROR_RESEED_REQUIRED;
   }

   //The maximum number of bits per request is 2^19
   if(outputLen > HMAC_DRBG_MAX_BYTES_PER_REQUEST)
   {
      return ERROR_INVALID_LENGTH;
   }

   //Acquire exclusive access to the PRNG state
   osAcquireMutex(&context->mutex);

   //Point to the HMAC context
   hmacContext = &context->hmacContext;
   //Determine the output block length
   outLen = context->hashAlgo->digestSize;

   //The additional input string is received from the consuming application
   providedDataFrags[0].buffer = additionalInput;
   providedDataFrags[0].length = additionalInputLen;

   //Initialize status code
   error = NO_ERROR;

   //The length of the additional input string may be zero
   if(additionalInputLen > 0)
   {
      //Compute (Key, V) = HMAC_DRBG_Update(additional_input, Key, V)
      error = hmacDrbgUpdate(context, providedDataFrags,
         arraysize(providedDataFrags));
   }

   //Generate the requested number of bytes
   while(outputLen > 0 && !error)
   {
      //Number of bytes to generate at a time
      n = MIN(outputLen, outLen);

      //Initialize HMAC calculation
      error = hmacInit(hmacContext, context->hashAlgo, context->k, outLen);

      //Check status code
      if(!error)
      {
         //Compute V = HMAC(Key, V)
         hmacUpdate(hmacContext, context->v, outLen);
         hmacFinal(hmacContext, context->v);

         //Copy data to the output buffer
         osMemcpy(output, context->v, n);

         //Next output block
         output += n;
         outputLen -= n;
      }
   }

   //Check status code
   if(!error)
   {
      //Compute (Key, V) = HMAC_DRBG_Update(additional_input, Key, V)
      if(additionalInputLen > 0)
      {
         error = hmacDrbgUpdate(context, providedDataFrags,
            arraysize(providedDataFrags));
      }
      else
      {
         error = hmacDrbgUpdate(context, NULL, 0);
      }
   }

   //Check status code
   if(!error)
   {
      //Increment reseed_counter
      context->reseedCounter++;
   }
   else
   {
      //The DRBG is left uninstantiated
      context->reseedCounter = 0;
   }

   //Release exclusive access to the PRNG state
   osReleaseMutex(&context->mutex);

   //Return status code
   return error;
}


/**
 * @brief Release PRNG context
 * @param[in] context Pointer to the HMAC_DRBG context
 **/

void hmacDrbgDeinit(HmacDrbgContext *context)
{
   //Valid HMAC_DRBG context?
   if(context != NULL)
   {
      //Free previously allocated resources
      osDeleteMutex(&context->mutex);

      //Erase the contents of the internal state
      cryptoZeroizeMem(context, sizeof(HmacDrbgContext));
   }
}


/**
 * @brief Update internal state
 * @param[in] context Pointer to the HMAC_DRBG context
 * @param[in] providedDataFrags Array of fragments representing the data
 * @param[in] providedDataNumFrags Number of fragments representing the data
 * @return Error code
 **/

error_t hmacDrbgUpdate(HmacDrbgContext *context,
   const DataFrag *providedDataFrags, uint_t providedDataNumFrags)
{
   error_t error;
   uint8_t c;
   size_t i;
   size_t outLen;
   HmacContext *hmacContext;

   //Point to the HMAC context
   hmacContext = &context->hmacContext;
   //Determine the output block length
   outLen = context->hashAlgo->digestSize;

   //Constant byte 0x00
   c = 0;

   //Initialize HMAC calculation
   error = hmacInit(hmacContext, context->hashAlgo, context->k, outLen);

   //Check status code
   if(!error)
   {
      //Compute K = HMAC(K, V || 0x00 || provided_data)
      hmacUpdate(hmacContext, context->v, outLen);
      hmacUpdate(hmacContext, &c, sizeof(c));

      for(i = 0; i < providedDataNumFrags; i++)
      {
         hmacUpdate(hmacContext, providedDataFrags[i].buffer,
            providedDataFrags[i].length);
      }

      hmacFinal(hmacContext, context->k);

      //Initialize HMAC calculation
      error = hmacInit(hmacContext, context->hashAlgo, context->k, outLen);
   }

   //Check status code
   if(!error)
   {
      //Compute V = HMAC(K, V)
      hmacUpdate(hmacContext, context->v, outLen);
      hmacFinal(hmacContext, context->v);
   }

   //Any data provided?
   if(providedDataNumFrags > 0 && !error)
   {
      //Constant byte 0x01
      c = 1;

      //Initialize HMAC calculation
      error = hmacInit(hmacContext, context->hashAlgo, context->k, outLen);

      //Check status code
      if(!error)
      {
         //Compute K = HMAC(K, V || 0x01 || provided_data)
         hmacUpdate(hmacContext, context->v, outLen);
         hmacUpdate(hmacContext, &c, sizeof(c));

         for(i = 0; i < providedDataNumFrags; i++)
         {
            hmacUpdate(hmacContext, providedDataFrags[i].buffer,
               providedDataFrags[i].length);
         }

         hmacFinal(hmacContext, context->k);

         //Initialize HMAC calculation
         error = hmacInit(hmacContext, context->hashAlgo, context->k, outLen);
      }

      //Check status code
      if(!error)
      {
         //Compute V = HMAC(K, V)
         hmacUpdate(hmacContext, context->v, outLen);
         hmacFinal(hmacContext, context->v);
      }
   }

   //Return status code
   return error;
}

#endif
