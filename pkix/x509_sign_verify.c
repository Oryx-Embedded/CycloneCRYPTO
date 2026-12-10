/**
 * @file x509_sign_verify.c
 * @brief RSA/DSA/ECDSA/EdDSA signature verification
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
#include "pkix/x509_key_parse.h"
#include "pkix/x509_sign_verify.h"
#include "encoding/oid.h"
#include "debug.h"

//Check crypto library configuration
#if (X509_SUPPORT == ENABLED)

//Signature generation/verification callback functions
#if (X509_SIGN_CALLBACK_SUPPORT == ENABLED)
   static X509SignVerifyCallback x509SignVerifyCallback = NULL;
#endif


/**
 * @brief Register signature verification callback function
 * @param[in] callback Signature verification callback function
 * @return Error code
 **/

error_t x509RegisterSignVerifyCallback(X509SignVerifyCallback callback)
{
#if (X509_SIGN_CALLBACK_SUPPORT == ENABLED)
   //Save callback function
   x509SignVerifyCallback = callback;
   //Successful processing
   return NO_ERROR;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief Signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] signAlgoId Signature algorithm identifier
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifySignature(const X509OctetString *tbsData,
   const X509SignAlgoId *signAlgoId,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
   error_t error;
   X509SignatureAlgo signAlgo;
   const HashAlgo *hashAlgo;

#if (X509_SIGN_CALLBACK_SUPPORT == ENABLED)
   //Valid signature verification callback function?
   if(x509SignVerifyCallback != NULL)
   {
      //Invoke user-defined callback
      error = x509SignVerifyCallback(tbsData, signAlgoId, publicKeyInfo,
         signature);
   }
   else
#endif
   {
      //No callback function registered
      error = ERROR_UNSUPPORTED_SIGNATURE_ALGO;
   }

   //Check status code
   if(error == ERROR_UNSUPPORTED_SIGNATURE_ALGO)
   {
      //Retrieve the signature algorithm that was used to sign the certificate
      error = x509GetSignHashAlgo(signAlgoId, &signAlgo, &hashAlgo);

      //Check status code
      if(!error)
      {
#if (X509_RSA_SUPPORT == ENABLED && RSA_SUPPORT == ENABLED)
         //RSA signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_RSA)
         {
            //Verify RSA signature (RSASSA-PKCS1-v1_5 signature scheme)
            error = x509VerifyRsaSignature(tbsData, hashAlgo, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_RSA_PSS_SUPPORT == ENABLED && RSA_SUPPORT == ENABLED)
         //RSA-PSS signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_RSA_PSS)
         {
            size_t oidLen;
            const uint8_t *oid;
            const HashAlgo *mgfHashAlgo;

            //Get the OID of the signature algorithm
            oid = signAlgoId->oid.value;
            oidLen = signAlgoId->oid.length;

            //Check signature algorithm
            if(OID_COMP(oid, oidLen, RSASSA_PSS_SHAKE128_OID) == 0)
            {
               //The saltLength must be 32 bytes for id-RSASSA-PSS-SHAKE128
               //(refer to RFC 8692, section 4.1.1)
               error = x509VerifyRsaPssSignature(tbsData, hashAlgo, hashAlgo,
                  32, publicKeyInfo, signature);
            }
            else if(OID_COMP(oid, oidLen, RSASSA_PSS_SHAKE256_OID) == 0)
            {
               //The saltLength must be 64 bytes for id-RSASSA-PSS-SHAKE256
               //(refer to RFC 8692, section 4.1.1)
               error = x509VerifyRsaPssSignature(tbsData, hashAlgo, hashAlgo,
                  64, publicKeyInfo, signature);
            }
            else
            {
               //Get the OID of the MGF algorithm
               oid = signAlgoId->rsaPssParams.maskGenAlgo.value;
               oidLen = signAlgoId->rsaPssParams.maskGenAlgo.length;

               //MGF1 mask generation function?
               if(OID_COMP(oid, oidLen, MGF1_OID) == 0)
               {
                  //Get the OID of the MGF hash algorithm
                  oid = signAlgoId->rsaPssParams.maskGenHashAlgo.value;
                  oidLen = signAlgoId->rsaPssParams.maskGenHashAlgo.length;

                  //Select the MGF hash algorithm
                  mgfHashAlgo = x509GetHashAlgo(oid, oidLen);

                  //Valid MGF hash algorithm?
                  if(mgfHashAlgo != NULL)
                  {
                     //The saltLength field of the RSASSA-PSS-params is the
                     //octet length of the salt
                     error = x509VerifyRsaPssSignature(tbsData, hashAlgo,
                        mgfHashAlgo, signAlgoId->rsaPssParams.saltLen,
                        publicKeyInfo, signature);
                  }
                  else
                  {
                     //The MGF hash algorithm is not supported
                     error = ERROR_UNSUPPORTED_SIGNATURE_ALGO;
                  }
               }
               else
               {
                  //The MGF algorithm is not supported
                  error = ERROR_UNSUPPORTED_SIGNATURE_ALGO;
               }
            }
         }
         else
#endif
#if (X509_DSA_SUPPORT == ENABLED && DSA_SUPPORT == ENABLED)
         //DSA signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_DSA)
         {
            //Verify DSA signature
            error = x509VerifyDsaSignature(tbsData, hashAlgo, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_ECDSA_SUPPORT == ENABLED && ECDSA_SUPPORT == ENABLED)
         //ECDSA signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_ECDSA)
         {
            //Verify ECDSA signature
            error = x509VerifyEcdsaSignature(tbsData, hashAlgo, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_SM2_SUPPORT == ENABLED && SM2_SUPPORT == ENABLED)
         //SM2 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_SM2)
         {
            //Verify SM2 signature
            error = x509VerifySm2Signature(tbsData, hashAlgo, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_ED25519_SUPPORT == ENABLED && ED25519_SUPPORT == ENABLED)
         //Ed25519 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_ED25519)
         {
            //Verify Ed25519 signature (PureEdDSA mode)
            error = x509VerifyEd25519Signature(tbsData, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_ED448_SUPPORT == ENABLED && ED448_SUPPORT == ENABLED)
         //Ed448 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_ED448)
         {
            //Verify Ed448 signature (PureEdDSA mode)
            error = x509VerifyEd448Signature(tbsData, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_MLDSA44_SUPPORT == ENABLED && MLDSA44_SUPPORT == ENABLED)
         //ML-DSA-44 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_MLDSA44)
         {
            //Verify ML-DSA-44 signature
            error = x509VerifyMldsa44Signature(tbsData, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_MLDSA65_SUPPORT == ENABLED && MLDSA65_SUPPORT == ENABLED)
         //ML-DSA-65 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_MLDSA65)
         {
            //Verify ML-DSA-65 signature
            error = x509VerifyMldsa65Signature(tbsData, publicKeyInfo,
               signature);
         }
         else
#endif
#if (X509_MLDSA87_SUPPORT == ENABLED && MLDSA87_SUPPORT == ENABLED)
         //ML-DSA-87 signature algorithm?
         if(signAlgo == X509_SIGN_ALGO_MLDSA87)
         {
            //Verify ML-DSA-87 signature
            error = x509VerifyMldsa87Signature(tbsData, publicKeyInfo,
               signature);
         }
         else
#endif
         //Invalid signature algorithm?
         {
            //Report an error
            error = ERROR_UNSUPPORTED_SIGNATURE_ALGO;
         }
      }
   }

   //Return status code
   return error;
}


/**
 * @brief RSA signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] hashAlgo Underlying hash function
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyRsaSignature(const X509OctetString *tbsData,
   const HashAlgo *hashAlgo, const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_RSA_SUPPORT == ENABLED && RSA_SUPPORT == ENABLED)
   error_t error;
   uint_t k;
   RsaPublicKey rsaPublicKey;
   uint8_t digest[MAX_HASH_DIGEST_SIZE];

   //Initialize RSA public key
   rsaInitPublicKey(&rsaPublicKey);

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      RSA_ENCRYPTION_OID) == 0)
   {
      //Digest the TBSCertificate structure using the specified hash algorithm
      error = hashAlgo->compute(tbsData->value, tbsData->length, digest);

      //Check status code
      if(!error)
      {
         //Import the RSA public key
         error = x509ImportRsaPublicKey(&rsaPublicKey, publicKeyInfo);
      }

      //Check status code
      if(!error)
      {
         //The RSA modulus must be an odd integer
         if(mpiIsEven(&rsaPublicKey.n))
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //Get the length of the modulus, in bits
         k = mpiGetBitLength(&rsaPublicKey.n);

         //Make sure the modulus is acceptable
         if(k < X509_MIN_RSA_MODULUS_SIZE || k > X509_MAX_RSA_MODULUS_SIZE)
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //The public exponent must be an odd integer greater than 1
         if(mpiCompInt(&rsaPublicKey.e, 1) <= 0 || mpiIsEven(&rsaPublicKey.e))
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //Get the length of the public exponent, in bits
         k = mpiGetBitLength(&rsaPublicKey.e);

         //Limit the size of the public exponent to bound the cost of the RSA
         //public operation
         if(k > X509_MAX_RSA_PUBLIC_EXPONENT_SIZE)
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }
      }

      //Check status code
      if(!error)
      {
         //Verify RSA signature (RSASSA-PKCS1-v1_5 signature scheme)
         error = rsassaPkcs1v15Verify(&rsaPublicKey, hashAlgo, digest,
            signature->value, signature->length);
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Release previously allocated resources
   rsaFreePublicKey(&rsaPublicKey);

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief RSA-PSS signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] hashAlgo Hash function
 * @param[in] mgfHashAlgo MGF hash function
 * @param[in] saltLen Length of the salt, in bytes
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyRsaPssSignature(const X509OctetString *tbsData,
   const HashAlgo *hashAlgo, const HashAlgo *mgfHashAlgo, size_t saltLen,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_RSA_PSS_SUPPORT == ENABLED && RSA_SUPPORT == ENABLED)
   error_t error;
   uint_t k;
   RsaPublicKey rsaPublicKey;
   uint8_t digest[MAX_HASH_DIGEST_SIZE];

   //Initialize RSA public key
   rsaInitPublicKey(&rsaPublicKey);

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      RSA_ENCRYPTION_OID) == 0 ||
      OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      RSASSA_PSS_OID) == 0)
   {
      const X509RsaPssParameters *params;

      //Initialize status code
      error = NO_ERROR;

      //RSA-PSS public key?
      if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
         RSASSA_PSS_OID) == 0)
      {
         //Point to the RSASSA-PSS parameters of the public key
         params = &publicKeyInfo->rsaPssParams;

         //When the parameters are present, the signature must use the hash
         //function and the mask generation function they identify, and a salt
         //at least as long as the minimum salt length
         if(params->hashAlgo.length > 0)
         {
            //MGF1 mask generation function?
            if(OID_COMP(params->maskGenAlgo.value, params->maskGenAlgo.length,
               MGF1_OID) == 0)
            {
               //Check the hash algorithm and the MGF hash algorithm
               if(x509GetHashAlgo(params->hashAlgo.value,
                  params->hashAlgo.length) == hashAlgo &&
                  x509GetHashAlgo(params->maskGenHashAlgo.value,
                  params->maskGenHashAlgo.length) == mgfHashAlgo)
               {
                  //Check the length of the salt
                  if(saltLen < params->saltLen)
                  {
                     //The salt is shorter than the minimum salt length
                     error = ERROR_INVALID_SIGNATURE;
                  }
               }
               else
               {
                  //The hash algorithms do not match the public key
                  error = ERROR_INVALID_SIGNATURE;
               }
            }
            else
            {
               //The MGF algorithm is not supported
               error = ERROR_INVALID_SIGNATURE;
            }
         }
      }

      //Check status code
      if(!error)
      {
         //Digest the TBSCertificate structure using the specified hash
         //algorithm
         error = hashAlgo->compute(tbsData->value, tbsData->length, digest);
      }

      //Check status code
      if(!error)
      {
         //Import the RSA public key
         error = x509ImportRsaPublicKey(&rsaPublicKey, publicKeyInfo);
      }

      //Check status code
      if(!error)
      {
         //The RSA modulus must be an odd integer
         if(mpiIsEven(&rsaPublicKey.n))
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //Get the length of the modulus, in bits
         k = mpiGetBitLength(&rsaPublicKey.n);

         //Make sure the modulus is acceptable
         if(k < X509_MIN_RSA_MODULUS_SIZE || k > X509_MAX_RSA_MODULUS_SIZE)
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //The public exponent must be an odd integer greater than 1
         if(mpiCompInt(&rsaPublicKey.e, 1) <= 0 || mpiIsEven(&rsaPublicKey.e))
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }

         //Get the length of the public exponent, in bits
         k = mpiGetBitLength(&rsaPublicKey.e);

         //Limit the size of the public exponent to bound the cost of the RSA
         //public operation
         if(k > X509_MAX_RSA_PUBLIC_EXPONENT_SIZE)
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }
      }

      //Check status code
      if(!error)
      {
         //Verify RSA signature (RSASSA-PSS signature scheme)
         error = rsassaPssVerify(&rsaPublicKey, hashAlgo, mgfHashAlgo, saltLen,
            digest, signature->value, signature->length);
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Release previously allocated resources
   rsaFreePublicKey(&rsaPublicKey);

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief DSA signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] hashAlgo Underlying hash function
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyDsaSignature(const X509OctetString *tbsData,
   const HashAlgo *hashAlgo, const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_DSA_SUPPORT == ENABLED && DSA_SUPPORT == ENABLED)
   error_t error;
   uint_t k;
   DsaPublicKey dsaPublicKey;
   DsaSignature dsaSignature;
   uint8_t digest[MAX_HASH_DIGEST_SIZE];

   //Initialize DSA public key
   dsaInitPublicKey(&dsaPublicKey);
   //Initialize DSA signature
   dsaInitSignature(&dsaSignature);

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      DSA_OID) == 0)
   {
      //Digest the TBSCertificate structure using the specified hash algorithm
      error = hashAlgo->compute(tbsData->value, tbsData->length, digest);

      //Check status code
      if(!error)
      {
         //Import the DSA public key
         error = x509ImportDsaPublicKey(&dsaPublicKey, publicKeyInfo);
      }

      //Check status code
      if(!error)
      {
         //Get the length of the prime modulus, in bits
         k = mpiGetBitLength(&dsaPublicKey.params.p);

         //Make sure the prime modulus is acceptable
         if(k < X509_MIN_DSA_MODULUS_SIZE || k > X509_MAX_DSA_MODULUS_SIZE)
         {
            //Report an error
            error = ERROR_INVALID_KEY;
         }
      }

      //Check status code
      if(!error)
      {
         //Read the ASN.1 encoded signature
         error = dsaImportSignature(&dsaSignature, signature->value,
            signature->length);
      }

      //Check status code
      if(!error)
      {
         //Verify DSA signature
         error = dsaVerifySignature(&dsaPublicKey, digest, hashAlgo->digestSize,
            &dsaSignature);
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Release previously allocated resources
   dsaFreePublicKey(&dsaPublicKey);
   dsaFreeSignature(&dsaSignature);

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief ECDSA signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] hashAlgo Underlying hash function
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyEcdsaSignature(const X509OctetString *tbsData,
   const HashAlgo *hashAlgo, const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_ECDSA_SUPPORT == ENABLED && ECDSA_SUPPORT == ENABLED)
   error_t error;
   const EcCurve *curve;
   EcPublicKey ecPublicKey;
   EcdsaSignature ecdsaSignature;
   uint8_t digest[MAX_HASH_DIGEST_SIZE];

   //Initialize EC public key
   ecInitPublicKey(&ecPublicKey);
   //Initialize ECDSA signature
   ecdsaInitSignature(&ecdsaSignature);

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      EC_PUBLIC_KEY_OID) == 0)
   {
      //Get the elliptic curve that matches the OID
      curve = x509GetCurve(publicKeyInfo->ecParams.namedCurve.value,
         publicKeyInfo->ecParams.namedCurve.length);

      //Make sure the specified elliptic curve is supported
      if(curve != NULL)
      {
         //Digest the TBSCertificate structure using the specified hash algorithm
         error = hashAlgo->compute(tbsData->value, tbsData->length, digest);

         //Check status code
         if(!error)
         {
            //Import the EC public key
            error = ecImportPublicKey(&ecPublicKey, curve,
               publicKeyInfo->ecPublicKey.q.value,
               publicKeyInfo->ecPublicKey.q.length, EC_PUBLIC_KEY_FORMAT_X963);
         }

         //Check status code
         if(!error)
         {
            //Read the ASN.1 encoded signature
            error = ecdsaImportSignature(&ecdsaSignature, curve, signature->value,
               signature->length, ECDSA_SIGNATURE_FORMAT_ASN1);
         }

         //Check status code
         if(!error)
         {
            //Verify ECDSA signature
            error = ecdsaVerifySignature(&ecPublicKey, digest,
               hashAlgo->digestSize, &ecdsaSignature);
         }
      }
      else
      {
         //Invalid elliptic curve
         error = ERROR_BAD_CERTIFICATE;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Release previously allocated resources
   ecFreePublicKey(&ecPublicKey);
   ecdsaFreeSignature(&ecdsaSignature);

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief SM2 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] hashAlgo Underlying hash function
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifySm2Signature(const X509OctetString *tbsData,
   const HashAlgo *hashAlgo, const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_SM2_SUPPORT == ENABLED && SM2_SUPPORT == ENABLED)
   error_t error;
   EcPublicKey ecPublicKey;
   EcdsaSignature sm2Signature;

   //Initialize EC public key
   ecInitPublicKey(&ecPublicKey);
   //Initialize SM2 signature
   ecdsaInitSignature(&sm2Signature);

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      EC_PUBLIC_KEY_OID) == 0)
   {
      //SM2 elliptic curve?
      if(OID_COMP(publicKeyInfo->ecParams.namedCurve.value,
         publicKeyInfo->ecParams.namedCurve.length, SM2_OID) == 0)
      {
         //Import the EC public key
         error = ecImportPublicKey(&ecPublicKey, SM2_CURVE,
            publicKeyInfo->ecPublicKey.q.value,
            publicKeyInfo->ecPublicKey.q.length, EC_PUBLIC_KEY_FORMAT_X963);

         //Check status code
         if(!error)
         {
            //Read the ASN.1 encoded signature
            error = ecdsaImportSignature(&sm2Signature, SM2_CURVE,
               signature->value, signature->length,
               ECDSA_SIGNATURE_FORMAT_ASN1);
         }

         //Check status code
         if(!error)
         {
            //Verify SM2 signature
            error = sm2VerifySignature(&ecPublicKey, hashAlgo, SM2_DEFAULT_ID,
               osStrlen(SM2_DEFAULT_ID), tbsData->value, tbsData->length,
               &sm2Signature);
         }
      }
      else
      {
         //Invalid elliptic curve
         error = ERROR_BAD_CERTIFICATE;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Release previously allocated resources
   ecFreePublicKey(&ecPublicKey);
   ecdsaFreeSignature(&sm2Signature);

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief Ed25519 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyEd25519Signature(const X509OctetString *tbsData,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_ED25519_SUPPORT == ENABLED && ED25519_SUPPORT == ENABLED)
   error_t error;

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      ED25519_OID) == 0)
   {
      //Check the length of the public key
      if(publicKeyInfo->ecPublicKey.q.length == ED25519_PUBLIC_KEY_LEN)
      {
         //Check the length of the EdDSA signature
         if(signature->length == ED25519_SIGNATURE_LEN)
         {
            //Verify Ed25519 signature (PureEdDSA mode)
            error = ed25519VerifySignature(publicKeyInfo->ecPublicKey.q.value,
               tbsData->value, tbsData->length, NULL, 0, 0, signature->value);
         }
         else
         {
            //The length of the EdDSA signature is not valid
            error = ERROR_INVALID_SIGNATURE;
         }
      }
      else
      {
         //The length of the Ed25519 public key is not valid
         error = ERROR_ILLEGAL_PARAMETER;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief Ed448 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyEd448Signature(const X509OctetString *tbsData,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_ED448_SUPPORT == ENABLED && ED448_SUPPORT == ENABLED)
   error_t error;

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      ED448_OID) == 0)
   {
      //Check the length of the public key
      if(publicKeyInfo->ecPublicKey.q.length == ED448_PUBLIC_KEY_LEN)
      {
         //Check the length of the EdDSA signature
         if(signature->length == ED448_SIGNATURE_LEN)
         {
            //Verify Ed448 signature (PureEdDSA mode)
            error = ed448VerifySignature(publicKeyInfo->ecPublicKey.q.value,
               tbsData->value, tbsData->length, NULL, 0, 0, signature->value);
         }
         else
         {
            //The length of the EdDSA signature is not valid
            error = ERROR_INVALID_SIGNATURE;
         }
      }
      else
      {
         //The length of the Ed448 public key is not valid
         error = ERROR_ILLEGAL_PARAMETER;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief ML-DSA-44 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyMldsa44Signature(const X509OctetString *tbsData,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_MLDSA44_SUPPORT == ENABLED && MLDSA44_SUPPORT == ENABLED)
   error_t error;

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      MLDSA44_OID) == 0)
   {
      //Check the length of the public key
      if(publicKeyInfo->mldsaPublicKey.pk.length == MLDSA44_PUBLIC_KEY_LEN)
      {
         //Check the length of the ML-DSA-44 signature
         if(signature->length == MLDSA44_SIGNATURE_LEN)
         {
            //Verify ML-DSA-44 signature
            error = mldsa44VerifySignature(publicKeyInfo->mldsaPublicKey.pk.value,
               tbsData->value, tbsData->length, NULL, 0, signature->value);
         }
         else
         {
            //The length of the ML-DSA-44 signature is not valid
            error = ERROR_INVALID_SIGNATURE;
         }
      }
      else
      {
         //The length of the ML-DSA-44 public key is not valid
         error = ERROR_ILLEGAL_PARAMETER;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief ML-DSA-65 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyMldsa65Signature(const X509OctetString *tbsData,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_MLDSA65_SUPPORT == ENABLED && MLDSA65_SUPPORT == ENABLED)
   error_t error;

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      MLDSA65_OID) == 0)
   {
      //Check the length of the public key
      if(publicKeyInfo->mldsaPublicKey.pk.length == MLDSA65_PUBLIC_KEY_LEN)
      {
         //Check the length of the ML-DSA-65 signature
         if(signature->length == MLDSA65_SIGNATURE_LEN)
         {
            //Verify ML-DSA-65 signature
            error = mldsa65VerifySignature(publicKeyInfo->mldsaPublicKey.pk.value,
               tbsData->value, tbsData->length, NULL, 0, signature->value);
         }
         else
         {
            //The length of the ML-DSA-65 signature is not valid
            error = ERROR_INVALID_SIGNATURE;
         }
      }
      else
      {
         //The length of the ML-DSA-65 public key is not valid
         error = ERROR_ILLEGAL_PARAMETER;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


/**
 * @brief ML-DSA-87 signature verification
 * @param[in] tbsData Data whose signature is to be verified
 * @param[in] publicKeyInfo Issuer's public key
 * @param[in] signature Signature to be verified
 * @return Error code
 **/

error_t x509VerifyMldsa87Signature(const X509OctetString *tbsData,
   const X509SubjectPublicKeyInfo *publicKeyInfo,
   const X509OctetString *signature)
{
#if (X509_MLDSA87_SUPPORT == ENABLED && MLDSA87_SUPPORT == ENABLED)
   error_t error;

   //Check public key identifier
   if(OID_COMP(publicKeyInfo->oid.value, publicKeyInfo->oid.length,
      MLDSA87_OID) == 0)
   {
      //Check the length of the public key
      if(publicKeyInfo->mldsaPublicKey.pk.length == MLDSA87_PUBLIC_KEY_LEN)
      {
         //Check the length of the ML-DSA-87 signature
         if(signature->length == MLDSA87_SIGNATURE_LEN)
         {
            //Verify ML-DSA-87 signature
            error = mldsa87VerifySignature(publicKeyInfo->mldsaPublicKey.pk.value,
               tbsData->value, tbsData->length, NULL, 0, signature->value);
         }
         else
         {
            //The length of the ML-DSA-87 signature is not valid
            error = ERROR_INVALID_SIGNATURE;
         }
      }
      else
      {
         //The length of the ML-DSA-87 public key is not valid
         error = ERROR_ILLEGAL_PARAMETER;
      }
   }
   else
   {
      //Invalid algorithm identifier
      error = ERROR_WRONG_IDENTIFIER;
   }

   //Return status code
   return error;
#else
   //Not implemented
   return ERROR_NOT_IMPLEMENTED;
#endif
}


#endif
