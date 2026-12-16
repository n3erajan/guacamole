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

import org.apache.guacamole.idp.oidc.token.Pkce;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Tests for PKCE S256 challenge/verifier handling.
 */
public class PkceTest {

    /**
     * Code verifier from RFC 7636 Appendix B.
     */
    private static final String RFC_VERIFIER =
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /**
     * Expected S256 challenge for RFC_VERIFIER from RFC 7636 Appendix B.
     */
    private static final String RFC_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    public void testRfc7636Example() {
        assertEquals(RFC_CHALLENGE, Pkce.computeS256Challenge(RFC_VERIFIER));
        assertTrue(Pkce.isValidVerifier(RFC_VERIFIER));
        assertTrue(Pkce.isValidS256Challenge(RFC_CHALLENGE));
        assertTrue(Pkce.verifyS256(RFC_VERIFIER, RFC_CHALLENGE));
    }

    @Test
    public void testWrongVerifierRejected() {
        assertFalse(Pkce.verifyS256(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", RFC_CHALLENGE));
        assertFalse(Pkce.verifyS256(RFC_VERIFIER + "x", RFC_CHALLENGE));
        assertFalse(Pkce.verifyS256(RFC_VERIFIER, null));
    }

    @Test
    public void testVerifierFormatValidation() {
        assertFalse(Pkce.isValidVerifier(null));
        assertFalse(Pkce.isValidVerifier("short"));
        assertFalse(Pkce.isValidVerifier(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!")); // invalid char
        assertFalse(Pkce.isValidVerifier(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")); // 129 chars
        assertTrue(Pkce.isValidVerifier(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    @Test
    public void testChallengeFormatValidation() {
        assertFalse(Pkce.isValidS256Challenge(null));
        assertFalse(Pkce.isValidS256Challenge("short"));
        assertFalse(Pkce.isValidS256Challenge(
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM")); // invalid char
        assertTrue(Pkce.isValidS256Challenge(RFC_CHALLENGE));
    }

}
