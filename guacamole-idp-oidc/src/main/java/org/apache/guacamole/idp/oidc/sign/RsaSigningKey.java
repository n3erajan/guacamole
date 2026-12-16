/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.guacamole.idp.oidc.sign;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.guacamole.GuacamoleException;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwk.JsonWebKey;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.lang.JoseException;

/**
 * An RSA signing key used to sign ID tokens with RS256, along with the public
 * JWK representation published by the JWKS endpoint.
 */
public class RsaSigningKey {

    /**
     * The minimum acceptable RSA key size, in bits.
     */
    private static final int MIN_KEY_BITS = 2048;

    /**
     * Pattern which matches a PEM-encoded block, capturing its type and body.
     */
    private static final Pattern PEM_PATTERN = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+?)-----([\\s\\S]*?)-----END \\1-----");

    /**
     * The DER-encoded algorithm identifier for RSA encryption
     * (rsaEncryption, OID 1.2.840.113549.1.1.1) with NULL parameters.
     */
    private static final byte[] RSA_ALGORITHM_IDENTIFIER = {
        0x30, 0x0d,
        0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86,
        (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00
    };

    /**
     * The key ID ("kid") published for this key.
     */
    private final String keyId;

    /**
     * The RSA private key used for signing.
     */
    private final RSAPrivateKey privateKey;

    /**
     * The RSA public key corresponding to the private key.
     */
    private final RSAPublicKey publicKey;

    /**
     * Creates a new signing key from the given private key and key ID.
     *
     * @param keyId
     *     The key ID to publish for this key.
     *
     * @param privateKey
     *     The RSA private key.
     *
     * @param publicKey
     *     The RSA public key corresponding to the private key.
     */
    private RsaSigningKey(String keyId, RSAPrivateKey privateKey,
            RSAPublicKey publicKey) {
        this.keyId = keyId;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
    }

    /**
     * Loads an RSA private key from the given PEM file. Both PKCS#8
     * ("BEGIN PRIVATE KEY") and PKCS#1 ("BEGIN RSA PRIVATE KEY") unencrypted
     * PEM encodings are supported, as is a bare base64-encoded PKCS#8 key.
     *
     * @param keyFile
     *     The PEM file containing the RSA private key.
     *
     * @param configuredKeyId
     *     The desired key ID ("kid"), or null to derive a key ID from the
     *     public key.
     *
     * @return
     *     The loaded signing key.
     *
     * @throws GuacamoleException
     *     If the key file cannot be read or does not contain a valid,
     *     unencrypted RSA private key of at least 2048 bits.
     */
    public static RsaSigningKey load(File keyFile, String configuredKeyId)
            throws GuacamoleException {

        if (keyFile == null)
            throw new GuacamoleException("No OIDC IdP signing key file is configured.");

        String content;
        try {
            content = new String(Files.readAllBytes(keyFile.toPath()),
                    StandardCharsets.UTF_8).trim();
        }
        catch (IOException e) {
            throw new GuacamoleException("Unable to read OIDC IdP signing key file \""
                    + keyFile + "\": " + e.getMessage(), e);
        }

        byte[] pkcs8;
        Matcher matcher = PEM_PATTERN.matcher(content);
        if (matcher.find()) {

            String type = matcher.group(1).trim();
            byte[] der;
            try {
                der = Base64.getDecoder().decode(
                        matcher.group(2).replaceAll("\\s", ""));
            }
            catch (IllegalArgumentException e) {
                throw new GuacamoleException("OIDC IdP signing key file \""
                        + keyFile + "\" contains invalid base64 data.", e);
            }

            if ("PRIVATE KEY".equals(type))
                pkcs8 = der;
            else if ("RSA PRIVATE KEY".equals(type))
                pkcs8 = pkcs1ToPkcs8(der);
            else if ("ENCRYPTED PRIVATE KEY".equals(type))
                throw new GuacamoleException("The OIDC IdP signing key in \""
                        + keyFile + "\" is encrypted. Provide an unencrypted "
                        + "PKCS#8 or PKCS#1 RSA private key.");
            else
                throw new GuacamoleException("Unsupported PEM block \""
                        + type + "\" in OIDC IdP signing key file \"" + keyFile
                        + "\". Provide an unencrypted PKCS#8 or PKCS#1 RSA private key.");

        }
        else {
            try {
                pkcs8 = Base64.getDecoder().decode(content.replaceAll("\\s", ""));
            }
            catch (IllegalArgumentException e) {
                throw new GuacamoleException("OIDC IdP signing key file \""
                        + keyFile + "\" is not a valid PEM or base64-encoded "
                        + "PKCS#8 RSA private key.", e);
            }
        }

        RSAPrivateKey privateKey;
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            privateKey = (RSAPrivateKey) keyFactory.generatePrivate(
                    new PKCS8EncodedKeySpec(pkcs8));
        }
        catch (GeneralSecurityException | ClassCastException e) {
            throw new GuacamoleException("OIDC IdP signing key file \""
                    + keyFile + "\" is not a valid RSA private key: "
                    + e.getMessage(), e);
        }

        if (!(privateKey instanceof RSAPrivateCrtKey))
            throw new GuacamoleException("OIDC IdP signing key in \"" + keyFile
                    + "\" must be an RSA private key including CRT parameters.");

        RSAPrivateCrtKey crtKey = (RSAPrivateCrtKey) privateKey;

        RSAPublicKey publicKey;
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            publicKey = (RSAPublicKey) keyFactory.generatePublic(
                    new RSAPublicKeySpec(crtKey.getModulus(), crtKey.getPublicExponent()));
        }
        catch (GeneralSecurityException | ClassCastException e) {
            throw new GuacamoleException("Unable to derive the RSA public key "
                    + "from the OIDC IdP signing key in \"" + keyFile + "\": "
                    + e.getMessage(), e);
        }

        if (publicKey.getModulus().bitLength() < MIN_KEY_BITS)
            throw new GuacamoleException("OIDC IdP signing key in \"" + keyFile
                    + "\" is too small (" + publicKey.getModulus().bitLength()
                    + " bits). An RSA key of at least " + MIN_KEY_BITS
                    + " bits is required.");

        String keyId = configuredKeyId;
        if (keyId == null || keyId.trim().isEmpty())
            keyId = deriveKeyId(publicKey);
        else
            keyId = keyId.trim();

        return new RsaSigningKey(keyId, privateKey, publicKey);

    }

    /**
     * Derives a stable key ID from the given RSA public key by hashing its
     * modulus and public exponent.
     *
     * @param publicKey
     *     The RSA public key to derive a key ID from.
     *
     * @return
     *     A derived key ID.
     */
    private static String deriveKeyId(RSAPublicKey publicKey) {

        String input = publicKey.getModulus().toString(16) + "."
                + publicKey.getPublicExponent().toString(16);

        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest)
                hex.append(String.format("%02x", b & 0xff));
            return "guac-" + hex.substring(0, 16);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }

    }

    /**
     * Converts a PKCS#1 RSAPrivateKey DER structure to an unencrypted PKCS#8
     * PrivateKeyInfo DER structure by wrapping it in the required sequence.
     *
     * @param pkcs1
     *     The PKCS#1 DER-encoded private key.
     *
     * @return
     *     The equivalent PKCS#8 DER-encoded private key.
     */
    private static byte[] pkcs1ToPkcs8(byte[] pkcs1) {

        // Version INTEGER 0
        byte[] version = { 0x02, 0x01, 0x00 };

        // OCTET STRING containing the PKCS#1 key
        byte[] privateKeyOctets = derEncode(0x04, pkcs1);

        // PrivateKeyInfo SEQUENCE
        return derEncode(0x30, concatenate(version, RSA_ALGORITHM_IDENTIFIER,
                privateKeyOctets));

    }

    /**
     * Encodes the given content as a DER tag-length-value structure.
     *
     * @param tag
     *     The DER tag byte.
     *
     * @param content
     *     The content to encode.
     *
     * @return
     *     The DER-encoded structure.
     */
    private static byte[] derEncode(int tag, byte[] content) {

        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 6);
        out.write(tag);

        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        }
        else {
            int bytes = 0;
            for (int remaining = length; remaining > 0; remaining >>= 8)
                bytes++;
            out.write(0x80 | bytes);
            for (int shift = (bytes - 1) * 8; shift >= 0; shift -= 8)
                out.write((length >> shift) & 0xff);
        }

        out.write(content, 0, content.length);
        return out.toByteArray();

    }

    /**
     * Concatenates the given byte arrays.
     *
     * @param parts
     *     The arrays to concatenate.
     *
     * @return
     *     A new array containing the concatenation of all given arrays.
     */
    private static byte[] concatenate(byte[]... parts) {

        int length = 0;
        for (byte[] part : parts)
            length += part.length;

        ByteArrayOutputStream out = new ByteArrayOutputStream(length);
        for (byte[] part : parts)
            out.write(part, 0, part.length);
        return out.toByteArray();

    }

    /**
     * Returns the key ID ("kid") of this signing key.
     *
     * @return
     *     The key ID.
     */
    public String getKeyId() {
        return keyId;
    }

    /**
     * Returns the RSA public key corresponding to this signing key.
     *
     * @return
     *     The RSA public key.
     */
    public RSAPublicKey getPublicKey() {
        return publicKey;
    }

    /**
     * Returns the public JWK parameters of this key, suitable for inclusion in
     * a JWKS document. Private key parameters are never included.
     *
     * @return
     *     The public JWK parameters.
     */
    public Map<String, Object> getPublicJwkParams() {

        RsaJsonWebKey jwk = new RsaJsonWebKey(publicKey);
        jwk.setKeyId(keyId);
        jwk.setUse("sig");
        jwk.setAlgorithm(AlgorithmIdentifiers.RSA_USING_SHA256);

        return jwk.toParams(JsonWebKey.OutputControlLevel.PUBLIC_ONLY);

    }

    /**
     * Signs the given JWT claims as a compact RS256 JWS using this key.
     *
     * @param claims
     *     The claims to include in the signed JWT.
     *
     * @return
     *     The compact serialization of the signed JWT.
     *
     * @throws GuacamoleException
     *     If the claims cannot be serialized or signed.
     */
    public String sign(JwtClaims claims) throws GuacamoleException {

        try {
            JsonWebSignature jws = new JsonWebSignature();
            jws.setPayload(claims.toJson());
            jws.setKey(privateKey);
            jws.setKeyIdHeaderValue(keyId);
            jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
            return jws.getCompactSerialization();
        }
        catch (JoseException e) {
            throw new GuacamoleException("Unable to sign OIDC ID token: "
                    + e.getMessage(), e);
        }

    }

    /**
     * Returns the bit length of this key's RSA modulus.
     *
     * @return
     *     The RSA key size in bits.
     */
    public int getKeySizeBits() {
        BigInteger modulus = publicKey.getModulus();
        return modulus.bitLength();
    }

}
