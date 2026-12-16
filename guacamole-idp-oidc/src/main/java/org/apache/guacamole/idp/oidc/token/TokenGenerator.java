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

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Utility for generating unguessable, URL-safe random tokens.
 */
public final class TokenGenerator {

    /**
     * Cryptographically-secure random number generator for generating tokens.
     */
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * This utility class is not intended to be instantiated.
     */
    private TokenGenerator() {
    }

    /**
     * Generates a new random, URL-safe token (base64url without padding)
     * containing at least the given number of random bytes.
     *
     * @param numBytes
     *     The number of random bytes of entropy to include.
     *
     * @return
     *     A newly-generated random token.
     */
    public static String generateToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

}
