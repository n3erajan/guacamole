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

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.token.AuthorizationCode;
import org.apache.guacamole.idp.oidc.token.AuthorizationCodeService;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

/**
 * Tests for authorization code issuance, single-use consumption, and expiry.
 */
public class AuthorizationCodeServiceTest {

    private static final OIDCIdentity IDENTITY =
            new OIDCIdentity("alice", "alice", "Alice Example", "alice@example.com");

    private static Set<String> scopes() {
        return new LinkedHashSet<>(Arrays.asList("openid", "profile", "email"));
    }

    @Test
    public void testIssuedCodeIsBoundAndSingleUse() {

        AtomicLong now = new AtomicLong(1_000_000L);
        AuthorizationCodeService service =
                new AuthorizationCodeService(60_000L, now::get);

        String code = service.create("dsm", "https://nas.example.com",
                IDENTITY, scopes(), "nonce-1",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256");

        assertNotNull(code);
        assertEquals(43, code.length());

        AuthorizationCode consumed = service.consume(code);
        assertNotNull(consumed);
        assertEquals(code, consumed.getCode());
        assertEquals("dsm", consumed.getClientId());
        assertEquals("https://nas.example.com", consumed.getRedirectUri());
        assertEquals(IDENTITY, consumed.getIdentity());
        assertEquals(scopes(), consumed.getScopes());
        assertEquals("nonce-1", consumed.getNonce());
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                consumed.getCodeChallenge());
        assertEquals("S256", consumed.getCodeChallengeMethod());
        assertEquals(1_000_000L, consumed.getIssuedAtMillis());
        assertEquals(1_060_000L, consumed.getExpiresAtMillis());

        // Single use: second consumption fails
        assertNull(service.consume(code));
        assertNull(service.consume(null));
        assertNull(service.consume("unknown-code"));

    }

    @Test
    public void testCodesExpireAfterValidityPeriod() {

        AtomicLong now = new AtomicLong(1_000_000L);
        AuthorizationCodeService service =
                new AuthorizationCodeService(60_000L, now::get);

        String code = service.create("dsm", "https://nas.example.com",
                IDENTITY, scopes(), null, null, null);

        now.addAndGet(59_999L);
        AuthorizationCode stillValid = service.consume(code);
        assertNotNull(stillValid);

        String expiringCode = service.create("dsm", "https://nas.example.com",
                IDENTITY, scopes(), null, null, null);
        now.addAndGet(60_000L);
        assertNull(service.consume(expiringCode));

    }

    @Test
    public void testCodesAreDistinct() {

        AtomicLong now = new AtomicLong(1_000_000L);
        AuthorizationCodeService service =
                new AuthorizationCodeService(60_000L, now::get);

        String first = service.create("dsm", "https://nas.example.com",
                IDENTITY, scopes(), null, null, null);
        String second = service.create("dsm", "https://nas.example.com",
                IDENTITY, scopes(), null, null, null);

        assertNotEquals(first, second);
        assertNotNull(service.consume(first));
        assertNotNull(service.consume(second));

    }

    @Test
    public void testDefaultValidityIsAtMostSixtySeconds() {
        assertEquals(60000L, AuthorizationCodeService.DEFAULT_CODE_VALIDITY_MILLIS);
    }

}
