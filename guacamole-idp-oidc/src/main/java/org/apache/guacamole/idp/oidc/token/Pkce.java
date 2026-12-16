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

package org.apache.guacamole.idp.oidc.token;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Utility for validating and verifying PKCE (RFC 7636) code challenges and
 * verifiers. Only the S256 challenge method is supported.
 */
public final class Pkce {

    /**
     * The only supported PKCE code challenge method.
     */
    public static final String METHOD_S256 = "S256";

    /**
     * Pattern matching a valid RFC 7636 code verifier: 43 to 128 characters
     * from the unreserved character set.
     */
    private static final Pattern VERIFIER_PATTERN =
            Pattern.compile("^[A-Za-z0-9\\-._~]{43,128}$");

    /**
     * Pattern matching a valid S256 code challenge: base64url (no padding) of
     * a 32-byte SHA-256 digest, which is always 43 characters.
     */
    private static final Pattern CHALLENGE_PATTERN =
            Pattern.compile("^[A-Za-z0-9\\-_]{43}$");

    /**
     * This utility class is not intended to be instantiated.
     */
    private Pkce() {
    }

    /**
     * Returns whether the given code challenge is a syntactically valid S256
     * challenge.
     *
     * @param codeChallenge
     *     The code challenge to test.
     *
     * @return
     *     true if the challenge is valid, false otherwise.
     */
    public static boolean isValidS256Challenge(String codeChallenge) {
        return codeChallenge != null
                && CHALLENGE_PATTERN.matcher(codeChallenge).matches();
    }

    /**
     * Returns whether the given code verifier is syntactically valid according
     * to RFC 7636.
     *
     * @param codeVerifier
     *     The code verifier to test.
     *
     * @return
     *     true if the verifier is valid, false otherwise.
     */
    public static boolean isValidVerifier(String codeVerifier) {
        return codeVerifier != null
                && VERIFIER_PATTERN.matcher(codeVerifier).matches();
    }

    /**
     * Computes the S256 code challenge for the given code verifier.
     *
     * @param codeVerifier
     *     The code verifier to transform.
     *
     * @return
     *     The base64url-encoded SHA-256 digest of the verifier.
     */
    public static String computeS256Challenge(String codeVerifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }
    }

    /**
     * Verifies that the given code verifier corresponds to the given S256 code
     * challenge, using a constant-time comparison.
     *
     * @param codeVerifier
     *     The code verifier presented at the token endpoint.
     *
     * @param codeChallenge
     *     The code challenge presented at the authorization endpoint.
     *
     * @return
     *     true if the verifier is valid and matches the challenge, false
     *     otherwise.
     */
    public static boolean verifyS256(String codeVerifier, String codeChallenge) {
        if (!isValidVerifier(codeVerifier) || codeChallenge == null)
            return false;

        byte[] computed = computeS256Challenge(codeVerifier)
                .getBytes(StandardCharsets.US_ASCII);
        byte[] expected = codeChallenge.getBytes(StandardCharsets.US_ASCII);

        return MessageDigest.isEqual(computed, expected);
    }

}
