/**
 * @file aegis256.c
 * @brief AEGIS-256 AEAD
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
#include "cipher/aes.h"
#include "aead/aegis256.h"
#include "debug.h"

//Check crypto library configuration
#if (AEGIS256_SUPPORT == ENABLED)

//C0 constant
static const uint32_t c0[4] =
{
   0x02010100, 0x0D080503, 0x59372215, 0x6279E990
};

//C1 constant
static const uint32_t c1[4] =
{
   0x55183DDB, 0xF12FC26D, 0x42311120, 0xDD28B573
};


/**
 * @brief Authenticated encryption using AEGIS-256
 * @param[in] k key
 * @param[in] kLen Length of the key
 * @param[in] n Nonce
 * @param[in] nLen Length of the nonce
 * @param[in] a Additional authenticated data
 * @param[in] aLen Length of the additional data
 * @param[in] p Plaintext to be encrypted
 * @param[out] c Ciphertext resulting from the encryption
 * @param[in] length Total number of data bytes to be encrypted
 * @param[out] t MAC resulting from the encryption process
 * @param[in] tLen Length of the MAC
 * @return Error code
 **/

error_t aegis256Encrypt(const uint8_t *k, size_t kLen, const uint8_t *n,
   size_t nLen, const uint8_t *a, size_t aLen, const uint8_t *p, uint8_t *c,
   size_t length, uint8_t *t, size_t tLen)
{
   size_t i;
   Aegis256State s;
   uint8_t buffer[16];

   //Check parameters
   if(k == NULL || n == NULL || t == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if(a == NULL && aLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if((p == NULL || c == NULL) && length != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The key length must be 32 bytes
   if(kLen != 32)
   {
      return ERROR_INVALID_LENGTH;
   }

   //The nonce length must be 32 bytes
   if(nLen != 32)
   {
      return ERROR_INVALID_LENGTH;
   }

   //Check the length of the authentication tag
   if(tLen != 16 && tLen != 32)
   {
      return ERROR_INVALID_LENGTH;
   }

   //Construct initial state
   aegis256Init(s, k, n);

   //Process additional authenticated data
   for(i = 0; (i + 16) <= aLen; i += 16)
   {
      //Absorb the current block
      aegis256Absorb(s, a + i);
   }

   //Process final block of additional authenticated data
   if(i < aLen)
   {
      //Pad the last block with zeros
      osMemset(buffer, 0, 16);
      osMemcpy(buffer, a + i, aLen - i);

      //Absorb the last block
      aegis256Absorb(s, buffer);
   }

   //Process data
   for(i = 0; (i + 16) <= length; i += 16)
   {
      //Encrypt the current block
      aegis256Enc(s, p + i, c + i);
   }

   //Process final block of data
   if(i < length)
   {
      //Pad the last block with zeros
      osMemset(buffer, 0, 16);
      osMemcpy(buffer, p + i, length - i);

      //Encrypt the last block
      aegis256Enc(s, buffer, buffer);

      //Copy the resulting ciphertext
      osMemcpy(c + i, buffer, length - i);
   }

   //Generate authentication tag
   aegis256Finalize(s, aLen, length, t, tLen);

   //Erase working state
   cryptoZeroizeMem(s, sizeof(Aegis256State));
   cryptoZeroizeMem(buffer, sizeof(buffer));

   //Successful encryption
   return NO_ERROR;
}


/**
 * @brief Authenticated decryption using AEGIS-256
 * @param[in] k key
 * @param[in] kLen Length of the key
 * @param[in] n Nonce
 * @param[in] nLen Length of the nonce
 * @param[in] a Additional authenticated data
 * @param[in] aLen Length of the additional data
 * @param[in] c Ciphertext to be decrypted
 * @param[out] p Plaintext resulting from the decryption
 * @param[in] length Total number of data bytes to be decrypted
 * @param[in] t MAC to be verified
 * @param[in] tLen Length of the MAC
 * @return Error code
 **/

error_t aegis256Decrypt(const uint8_t *k, size_t kLen, const uint8_t *n,
   size_t nLen, const uint8_t *a, size_t aLen, const uint8_t *c, uint8_t *p,
   size_t length, const uint8_t *t, size_t tLen)
{
   size_t i;
   uint8_t mask;
   Aegis256State s;
   uint8_t buffer[16];
   uint8_t tag[32];

   //Check parameters
   if(k == NULL || n == NULL || t == NULL)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if(a == NULL && aLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   if((c == NULL || p == NULL) && length != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The key length must be 32 bytes
   if(kLen != 32)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The nonce length must be 32 bytes
   if(nLen != 32)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //Check the length of the authentication tag
   if(tLen != 16 && tLen != 32)
   {
      return ERROR_INVALID_LENGTH;
   }

   //Construct initial state
   aegis256Init(s, k, n);

   //Process additional authenticated data
   for(i = 0; (i + 16) <= aLen; i += 16)
   {
      //Absorb the current block
      aegis256Absorb(s, a + i);
   }

   //Process final block of additional authenticated data
   if(i < aLen)
   {
      //Pad the last block with zeros
      osMemset(buffer, 0, 16);
      osMemcpy(buffer, a + i, aLen - i);

      //Absorb the last block
      aegis256Absorb(s, buffer);
   }

   //Process data
   for(i = 0; (i + 16) <= length; i += 16)
   {
      //Decrypt the current block
      aegis256Dec(s, c + i, p + i);
   }

   //Process final block of data
   if(i < length)
   {
      //Decrypt the last block
      aegis256DecPartial(s, c + i, p + i, length - i);
   }

   //Compute the expected authentication tag
   aegis256Finalize(s, aLen, length, tag, tLen);

   //The comparison of the input tag with the expected tag must be done in
   //constant time (refer to RFC 10032, section 4.2)
   for(mask = 0, i = 0; i < tLen; i++)
   {
      mask |= tag[i] ^ t[i];
   }

   //If tag verification fails, the decrypted message must not be given as
   //output. The decrypted message must be overwritten with zeros before the
   //function returns
   if(mask != 0)
   {
      cryptoZeroizeMem(p, length);
   }

   //Erase working state
   cryptoZeroizeMem(s, sizeof(Aegis256State));
   cryptoZeroizeMem(buffer, sizeof(buffer));
   cryptoZeroizeMem(tag, sizeof(tag));

   //Return status code
   return (mask == 0) ? NO_ERROR : ERROR_INVALID_TAG;
}


/**
 * @brief Expands a key and a nonce into a variable-length keystream
 * @param[in] k key
 * @param[in] kLen Length of the key
 * @param[in] n Nonce (optional parameter)
 * @param[in] nLen Length of the nonce
 * @param[out] ks The keystream
 * @param[in] ksLen Length of the keystream to generate, in bytes
 * @return Error code
 **/

error_t aegis256Stream(const uint8_t *k, size_t kLen, const uint8_t *n,
   size_t nLen, uint8_t *ks, size_t ksLen)
{
   uint8_t nonce[32];
   uint8_t tag[16];

   //Check parameters
   if(n == NULL && nLen != 0)
   {
      return ERROR_INVALID_PARAMETER;
   }

   //The nonce is optional
   if(nLen == 0)
   {
      //If unspecified, the nonce is set to N_MAX zero bytes
      osMemset(nonce, 0, 32);
   }
   else if(nLen == 32)
   {
      //Copy the nonce
      osMemcpy(nonce, n, 32);
   }
   else
   {
      //Report an error
      return ERROR_INVALID_PARAMETER;
   }

   //Zeroize the keystream
   osMemset(ks, 0, ksLen);

   //Compute stream, tag = Encrypt(Zeros(len), {}, key, nonce)
   return aegis256Encrypt(k, kLen, nonce, 32, NULL, 0, ks, ks, ksLen, tag, 16);
}


/**
 * @brief State update function
 * @param[in,out] state State {S0, ...S5}
 * @param[in] m The 128-bit block to be absorbed
 **/

void aegis256Update(Aegis256State s, const uint8_t *m)
{
   uint32_t s5[4];

   //Updates the state {S0, ...S5} using the 128-bit value
   s5[0] = s[5][0];
   s5[1] = s[5][1];
   s5[2] = s[5][2];
   s5[3] = s[5][3];

   aesRound(s[5], s[4], s[5]);
   aesRound(s[4], s[3], s[4]);
   aesRound(s[3], s[2], s[3]);
   aesRound(s[2], s[1], s[2]);
   aesRound(s[1], s[0], s[1]);

   s[0][0] ^= LOAD32LE(m);
   s[0][1] ^= LOAD32LE(m + 4);
   s[0][2] ^= LOAD32LE(m + 8);
   s[0][3] ^= LOAD32LE(m + 12);

   aesRound(s[0], s5, s[0]);
}


/**
 * @brief Initialization function
 * @param[out] state Initial state {S0, ...S5}
 * @param[in] key The encryption key
 * @param[in] nonce The public nonce
 **/

void aegis256Init(Aegis256State s, const uint8_t *key, const uint8_t *nonce)
{
   uint_t i;
   uint8_t kn[32];

   //Compute k0 ^ n0 and k1 ^ n1
   for(i = 0; i < 32; i++)
   {
      kn[i] = key[i] ^ nonce[i];
   }

   //Let S0 = k0 ^ n0
   s[0][0] = LOAD32LE(kn);
   s[0][1] = LOAD32LE(kn + 4);
   s[0][2] = LOAD32LE(kn + 8);
   s[0][3] = LOAD32LE(kn + 12);

   //Let S1 = k1 ^ n1
   s[1][0] = LOAD32LE(kn + 16);
   s[1][1] = LOAD32LE(kn + 20);
   s[1][2] = LOAD32LE(kn + 24);
   s[1][3] = LOAD32LE(kn + 28);

   //Let S2 = C1
   s[2][0] = c1[0];
   s[2][1] = c1[1];
   s[2][2] = c1[2];
   s[2][3] = c1[3];

   //Let S3 = C0
   s[3][0] = c0[0];
   s[3][1] = c0[1];
   s[3][2] = c0[2];
   s[3][3] = c0[3];

   //Let S4 = k0 ^ C0
   s[4][0] = LOAD32LE(key) ^ c0[0];
   s[4][1] = LOAD32LE(key + 4) ^ c0[1];
   s[4][2] = LOAD32LE(key + 8) ^ c0[2];
   s[4][3] = LOAD32LE(key + 12) ^ c0[3];

   //Let S5 = k1 ^ C1
   s[5][0] = LOAD32LE(key + 16) ^ c1[0];
   s[5][1] = LOAD32LE(key + 20) ^ c1[1];
   s[5][2] = LOAD32LE(key + 24) ^ c1[2];
   s[5][3] = LOAD32LE(key + 28) ^ c1[3];

   //Repeat 4 times
   for(i = 0; i < 4; i++)
   {
      //Compute Update(k0)
      aegis256Update(s, key);
      //Compute Update(k1)
      aegis256Update(s, key + 16);
      //Compute Update(k0 ^ n0)
      aegis256Update(s, kn);
      //Compute Update(k1 ^ n1)
      aegis256Update(s, kn + 16);
   }

   //Erase working state
   cryptoZeroizeMem(kn, sizeof(kn));
}


/**
 * @brief Input block absorption function
 * @param[in,out] state State {S0, ...S5}
 * @param[in] ai The 128-bit input block
 **/

void aegis256Absorb(Aegis256State s, const uint8_t *ai)
{
   //Compute Update(ai)
   aegis256Update(s, ai);
}


/**
 * @brief Input block encryption function
 * @param[in,out] state State {S0, ...S5}
 * @param[in] xi The 128-bit input block
 * @param[out] ci The 128-bit encrypted block
 **/

void aegis256Enc(Aegis256State s, const uint8_t *xi, uint8_t *ci)
{
   uint32_t z[4];

   //Let z = S1 ^ S4 ^ S5 ^ (S2 & S3)
   z[0] = s[1][0] ^ s[4][0] ^ s[5][0] ^ (s[2][0] & s[3][0]);
   z[1] = s[1][1] ^ s[4][1] ^ s[5][1] ^ (s[2][1] & s[3][1]);
   z[2] = s[1][2] ^ s[4][2] ^ s[5][2] ^ (s[2][2] & s[3][2]);
   z[3] = s[1][3] ^ s[4][3] ^ s[5][3] ^ (s[2][3] & s[3][3]);

   //Compute ci = xi ^ z
   z[0] ^= LOAD32LE(xi);
   z[1] ^= LOAD32LE(xi + 4);
   z[2] ^= LOAD32LE(xi + 8);
   z[3] ^= LOAD32LE(xi + 12);

   //Compute Update(xi)
   aegis256Update(s, xi);

   //Copy the resulting ciphertext
   STORE32LE(z[0], ci);
   STORE32LE(z[1], ci + 4);
   STORE32LE(z[2], ci + 8);
   STORE32LE(z[3], ci + 12);
}


/**
 * @brief Input block decryption function
 * @param[in,out] state State {S0, ...S5}
 * @param[in] ci The 128-bit encrypted block
 * @param[out] xi The 128-bit decrypted block
 **/

void aegis256Dec(Aegis256State s, const uint8_t *ci, uint8_t *xi)
{
   uint32_t z[4];

   //Let z = S1 ^ S4 ^ S5 ^ (S2 & S3)
   z[0] = s[1][0] ^ s[4][0] ^ s[5][0] ^ (s[2][0] & s[3][0]);
   z[1] = s[1][1] ^ s[4][1] ^ s[5][1] ^ (s[2][1] & s[3][1]);
   z[2] = s[1][2] ^ s[4][2] ^ s[5][2] ^ (s[2][2] & s[3][2]);
   z[3] = s[1][3] ^ s[4][3] ^ s[5][3] ^ (s[2][3] & s[3][3]);

   //Compute xi = ci ^ z
   z[0] ^= LOAD32LE(ci);
   z[1] ^= LOAD32LE(ci + 4);
   z[2] ^= LOAD32LE(ci + 8);
   z[3] ^= LOAD32LE(ci + 12);

   //Copy the resulting plaintext
   STORE32LE(z[0], xi);
   STORE32LE(z[1], xi + 4);
   STORE32LE(z[2], xi + 8);
   STORE32LE(z[3], xi + 12);

   //Compute Update(xi)
   aegis256Update(s, xi);
}


/**
 * @brief Input block decryption function for the last block
 * @param[in,out] state State {S0, ...S5}
 * @param[in] cn The encrypted input
 * @param[out] xn The decryption of cn
 * @param[in] length Length of the last block
 **/

void aegis256DecPartial(Aegis256State s, const uint8_t *cn, uint8_t *xn,
   size_t length)
{
   uint32_t z[4];
   uint8_t t[16];

   //Let z = S1 ^ S4 ^ S5 ^ (S2 & S3)
   z[0] = s[1][0] ^ s[4][0] ^ s[5][0] ^ (s[2][0] & s[3][0]);
   z[1] = s[1][1] ^ s[4][1] ^ s[5][1] ^ (s[2][1] & s[3][1]);
   z[2] = s[1][2] ^ s[4][2] ^ s[5][2] ^ (s[2][2] & s[3][2]);
   z[3] = s[1][3] ^ s[4][3] ^ s[5][3] ^ (s[2][3] & s[3][3]);

   //Let t = ZeroPad(cn, 128)
   osMemset(t, 0, 16);
   osMemcpy(t, cn, length);

   //Compute out = t ^ z
   z[0] ^= LOAD32LE(t);
   z[1] ^= LOAD32LE(t + 4);
   z[2] ^= LOAD32LE(t + 8);
   z[3] ^= LOAD32LE(t + 12);

   //Let xn = Truncate(out, |cn|)
   STORE32LE(z[0], t);
   STORE32LE(z[1], t + 4);
   STORE32LE(z[2], t + 8);
   STORE32LE(z[3], t + 12);
   osMemcpy(xn, t, length);

   //Let v = ZeroPad(xn, 128)
   osMemset(t + length, 0, 16 - length);

   //Compute Update(v)
   aegis256Update(s, t);
}


/**
 * @brief Authentication tag generation function
 * @param[in] state State {S0, ...S5}
 * @param[in] adLen The length of the associated data in bytes
 * @param[in] msgLen The length of the message in bytes
 * @param[out] tag The authentication tag
 * @param[in] tagLen Length of the authentication tag, in bytes
 **/

void aegis256Finalize(Aegis256State s, size_t adLen, size_t msgLen,
   uint8_t *tag, size_t tagLen)
{
   uint_t i;
   uint8_t t[16];

   //Encode ad_len_bits and msg_len_bits as 64-bit integers
   STORE64LE(adLen * 8, t);
   STORE64LE(msgLen * 8, t + 8);

   //Let t = S3 ^ (LE64(ad_len_bits) || LE64(msg_len_bits))
   t[0] ^= s[3][0] & 0xFF;
   t[1] ^= (s[3][0] >> 8) & 0xFF;
   t[2] ^= (s[3][0] >> 16) & 0xFF;
   t[3] ^= (s[3][0] >> 24) & 0xFF;
   t[4] ^= s[3][1] & 0xFF;
   t[5] ^= (s[3][1] >> 8) & 0xFF;
   t[6] ^= (s[3][1] >> 16) & 0xFF;
   t[7] ^= (s[3][1] >> 24) & 0xFF;
   t[8] ^= s[3][2] & 0xFF;
   t[9] ^= (s[3][2] >> 8) & 0xFF;
   t[10] ^= (s[3][2] >> 16) & 0xFF;
   t[11] ^= (s[3][2] >> 24) & 0xFF;
   t[12] ^= s[3][3] & 0xFF;
   t[13] ^= (s[3][3] >> 8) & 0xFF;
   t[14] ^= (s[3][3] >> 16) & 0xFF;
   t[15] ^= (s[3][3] >> 24) & 0xFF;

   //Repeat 7 times
   for(i = 0; i < 7; i++)
   {
      //Compute Update(t)
      aegis256Update(s, t);
   }

   //Check the length of the tag
   if(tagLen == 16)
   {
      //Compute tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5
      s[0][0] ^= s[1][0] ^ s[2][0] ^ s[3][0] ^ s[4][0] ^ s[5][0];
      s[0][1] ^= s[1][1] ^ s[2][1] ^ s[3][1] ^ s[4][1] ^ s[5][1];
      s[0][2] ^= s[1][2] ^ s[2][2] ^ s[3][2] ^ s[4][2] ^ s[5][2];
      s[0][3] ^= s[1][3] ^ s[2][3] ^ s[3][3] ^ s[4][3] ^ s[5][3];

      //Copy the 128-bit tag
      STORE32LE(s[0][0], tag);
      STORE32LE(s[0][1], tag + 4);
      STORE32LE(s[0][2], tag + 8);
      STORE32LE(s[0][3], tag + 12);
   }
   else
   {
      //Compute tag = (S0 ^ S1 ^ S2) || (S3 ^ S4 ^ S5)
      s[0][0] ^= s[1][0] ^ s[2][0];
      s[0][1] ^= s[1][1] ^ s[2][1];
      s[0][2] ^= s[1][2] ^ s[2][2];
      s[0][3] ^= s[1][3] ^ s[2][3];
      s[3][0] ^= s[4][0] ^ s[5][0];
      s[3][1] ^= s[4][1] ^ s[5][1];
      s[3][2] ^= s[4][2] ^ s[5][2];
      s[3][3] ^= s[4][3] ^ s[5][3];

      //Copy the 256-bit tag
      STORE32LE(s[0][0], tag);
      STORE32LE(s[0][1], tag + 4);
      STORE32LE(s[0][2], tag + 8);
      STORE32LE(s[0][3], tag + 12);
      STORE32LE(s[3][0], tag + 16);
      STORE32LE(s[3][1], tag + 20);
      STORE32LE(s[3][2], tag + 24);
      STORE32LE(s[3][3], tag + 28);
   }
}

#endif
