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
import org.apache.guacamole.idp.oidc.token.AccessToken;
import org.apache.guacamole.idp.oidc.token.AccessTokenService;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

/**
 * Tests for opaque access token issuance and validation.
 */
public class AccessTokenServiceTest {

    private static final OIDCIdentity IDENTITY =
            new OIDCIdentity("alice", "alice", "Alice Example", "alice@example.com");

    private static Set<String> scopes() {
        return new LinkedHashSet<>(Arrays.asList("openid", "profile", "email"));
    }

    @Test
    public void testIssueAndValidate() throws Exception {

        AtomicLong now = new AtomicLong(2_000_000L);
        AccessTokenService service = new AccessTokenService(30_000L, now::get);

        String token = service.issue("dsm", IDENTITY, scopes());
        assertNotNull(token);
        assertEquals(43, token.length());

        AccessToken validated = service.validate(token);
        assertNotNull(validated);
        assertEquals(token, validated.getToken());
        assertEquals("dsm", validated.getClientId());
        assertEquals(IDENTITY, validated.getIdentity());
        assertEquals(scopes(), validated.getScopes());
        assertEquals(2_000_000L, validated.getIssuedAtMillis());
        assertEquals(2_030_000L, validated.getExpiresAtMillis());

    }

    @Test
    public void testValidationFailsAfterExpiry() throws Exception {

        AtomicLong now = new AtomicLong(2_000_000L);
        AccessTokenService service = new AccessTokenService(30_000L, now::get);

        String token = service.issue("dsm", IDENTITY, scopes());

        now.addAndGet(29_999L);
        assertNotNull(service.validate(token));

        now.addAndGet(1L);
        assertNull(service.validate(token));
        assertNull(service.validate(null));
        assertNull(service.validate("unknown-token"));

    }

    @Test
    public void testIssuedTokensAreDistinct() throws Exception {

        AtomicLong now = new AtomicLong(2_000_000L);
        AccessTokenService service = new AccessTokenService(30_000L, now::get);

        String first = service.issue("dsm", IDENTITY, scopes());
        String second = service.issue("dsm", IDENTITY, scopes());

        assertNotEquals(first, second);
        assertNotNull(service.validate(first));
        assertNotNull(service.validate(second));

    }

}
