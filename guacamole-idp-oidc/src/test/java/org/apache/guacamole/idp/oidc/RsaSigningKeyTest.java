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

package org.apache.guacamole.idp.oidc;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.util.Map;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.sign.RsaSigningKey;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests for loading RSA signing keys from PEM files and publishing JWKs.
 */
public class RsaSigningKeyTest {

    @Test
    public void testLoadPkcs8PemWithConfiguredKeyId() throws Exception {
        KeyPair keyPair = TestKeys.generateKeyPair(2048);
        File file = TestKeys.writePkcs8Pem(keyPair);

        RsaSigningKey key = RsaSigningKey.load(file, "dsm-2026-01");

        assertEquals("dsm-2026-01", key.getKeyId());
        assertEquals(2048, key.getKeySizeBits());
        assertEquals(keyPair.getPublic(), key.getPublicKey());

        Map<String, Object> jwk = key.getPublicJwkParams();
        assertEquals("RSA", jwk.get("kty"));
        assertEquals("sig", jwk.get("use"));
        assertEquals("RS256", jwk.get("alg"));
        assertEquals("dsm-2026-01", jwk.get("kid"));
        assertNotNull(jwk.get("n"));
        assertNotNull(jwk.get("e"));
        assertFalse("Public JWK must not contain private exponent", jwk.containsKey("d"));
        assertFalse("Public JWK must not contain private prime", jwk.containsKey("p"));
        assertFalse("Public JWK must not contain private prime", jwk.containsKey("q"));
    }

    @Test
    public void testDerivedKeyIdIsStable() throws Exception {
        KeyPair keyPair = TestKeys.generateKeyPair(2048);
        File file = TestKeys.writePkcs8Pem(keyPair);

        RsaSigningKey first = RsaSigningKey.load(file, null);
        RsaSigningKey second = RsaSigningKey.load(file, "  ");

        assertNotNull(first.getKeyId());
        assertTrue(first.getKeyId().startsWith("guac-"));
        assertEquals(first.getKeyId(), second.getKeyId());
    }

    @Test
    public void testLoadPkcs1RsaPrivateKeyPem() throws Exception {
        KeyPair keyPair = TestKeys.generateKeyPair(2048);
        byte[] pkcs1 = extractPkcs1(keyPair.getPrivate().getEncoded());
        File file = TestKeys.writePem("RSA PRIVATE KEY", pkcs1);

        RsaSigningKey key = RsaSigningKey.load(file, "pkcs1-key");

        assertEquals("pkcs1-key", key.getKeyId());
        assertEquals(keyPair.getPublic(), key.getPublicKey());
    }

    @Test
    public void testRejectKeySmallerThan2048Bits() throws Exception {
        KeyPair smallKeyPair = TestKeys.generateKeyPair(1024);
        File file = TestKeys.writePkcs8Pem(smallKeyPair);

        try {
            RsaSigningKey.load(file, "too-small");
            fail("Expected a key smaller than 2048 bits to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }
    }

    @Test
    public void testRejectInvalidKeyFile() throws Exception {
        File file = File.createTempFile("guac-oidc-invalid-", ".pem");
        file.deleteOnExit();
        Files.write(file.toPath(), "not a valid key".getBytes(StandardCharsets.UTF_8));

        try {
            RsaSigningKey.load(file, "invalid");
            fail("Expected an invalid key file to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }
    }

    @Test
    public void testRejectEncryptedPem() throws Exception {
        File file = File.createTempFile("guac-oidc-encrypted-", ".pem");
        file.deleteOnExit();
        Files.write(file.toPath(), ("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                + "AAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII));

        try {
            RsaSigningKey.load(file, "encrypted");
            fail("Expected an encrypted key file to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }
    }

    /**
     * Extracts the inner PKCS#1 RSAPrivateKey from a PKCS#8 PrivateKeyInfo
     * DER structure.
     *
     * @param pkcs8
     *     The PKCS#8 DER bytes.
     *
     * @return
     *     The extracted PKCS#1 DER bytes.
     */
    private static byte[] extractPkcs1(byte[] pkcs8) {

        int[] offset = { 0 };
        expectTag(pkcs8, offset, 0x30);
        skipLength(pkcs8, offset);

        // Version INTEGER
        expectTag(pkcs8, offset, 0x02);
        skipLength(pkcs8, offset);
        offset[0] += pkcs8[offset[0] - 1];

        // AlgorithmIdentifier SEQUENCE
        expectTag(pkcs8, offset, 0x30);
        int algLength = readLength(pkcs8, offset);
        offset[0] += algLength;

        // PrivateKey OCTET STRING
        expectTag(pkcs8, offset, 0x04);
        int keyLength = readLength(pkcs8, offset);

        byte[] pkcs1 = new byte[keyLength];
        System.arraycopy(pkcs8, offset[0], pkcs1, 0, keyLength);
        return pkcs1;

    }

    private static void expectTag(byte[] data, int[] offset, int tag) {
        if ((data[offset[0]] & 0xff) != tag)
            throw new IllegalArgumentException("Unexpected DER tag.");
        offset[0]++;
    }

    private static int readLength(byte[] data, int[] offset) {
        int first = data[offset[0]++] & 0xff;
        if (first < 0x80)
            return first;
        int numBytes = first & 0x7f;
        int length = 0;
        for (int i = 0; i < numBytes; i++)
            length = (length << 8) | (data[offset[0]++] & 0xff);
        return length;
    }

    private static void skipLength(byte[] data, int[] offset) {
        readLength(data, offset);
    }

}
