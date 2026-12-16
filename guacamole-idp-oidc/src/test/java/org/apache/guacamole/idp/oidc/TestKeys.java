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

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.sign.RsaSigningKey;

/**
 * Test helpers for generating RSA keys and temporary PEM files.
 */
public final class TestKeys {

    /**
     * This utility class is not intended to be instantiated.
     */
    private TestKeys() {
    }

    /**
     * Generates a new RSA key pair of the given size.
     *
     * @param bits
     *     The size of the RSA key, in bits.
     *
     * @return
     *     The newly-generated key pair.
     *
     * @throws NoSuchAlgorithmException
     *     If RSA is not available.
     */
    public static KeyPair generateKeyPair(int bits) throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    /**
     * Writes the given key pair's private key to a temporary PKCS#8 PEM file.
     * The file is scheduled for deletion when the JVM exits.
     *
     * @param keyPair
     *     The key pair whose private key should be written.
     *
     * @return
     *     The temporary PEM file.
     *
     * @throws IOException
     *     If the file cannot be written.
     */
    public static File writePkcs8Pem(KeyPair keyPair) throws IOException {
        return writePem("PRIVATE KEY", keyPair.getPrivate().getEncoded());
    }

    /**
     * Writes the given DER data as a PEM block of the given type to a temporary
     * file. The file is scheduled for deletion when the JVM exits.
     *
     * @param type
     *     The PEM block type (for example "PRIVATE KEY").
     *
     * @param der
     *     The DER-encoded key data.
     *
     * @return
     *     The temporary PEM file.
     *
     * @throws IOException
     *     If the file cannot be written.
     */
    public static File writePem(String type, byte[] der) throws IOException {
        File file = File.createTempFile("guac-oidc-test-key-", ".pem");
        file.deleteOnExit();

        String pem = "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(der)
                + "\n-----END " + type + "-----\n";

        Files.write(file.toPath(), pem.getBytes(StandardCharsets.US_ASCII));
        return file;
    }

    /**
     * Generates a 2048-bit RSA key pair and loads it as an RsaSigningKey.
     *
     * @param keyId
     *     The key ID to use, or null to derive one.
     *
     * @return
     *     The loaded signing key.
     *
     * @throws Exception
     *     If key generation or loading fails.
     */
    public static RsaSigningKey generateSigningKey(String keyId) throws Exception {
        KeyPair keyPair = generateKeyPair(2048);
        File file = writePkcs8Pem(keyPair);
        return RsaSigningKey.load(file, keyId);
    }

    /**
     * Loads a signing key from a temporary PEM file created from the given key
     * pair.
     *
     * @param keyPair
     *     The key pair to write and load.
     *
     * @param keyId
     *     The key ID to use, or null to derive one.
     *
     * @return
     *     The loaded signing key.
     *
     * @throws IOException
     *     If the PEM file cannot be written.
     *
     * @throws GuacamoleException
     *     If the key cannot be loaded.
     */
    public static RsaSigningKey loadSigningKey(KeyPair keyPair, String keyId)
            throws IOException, GuacamoleException {
        return RsaSigningKey.load(writePkcs8Pem(keyPair), keyId);
    }

}
