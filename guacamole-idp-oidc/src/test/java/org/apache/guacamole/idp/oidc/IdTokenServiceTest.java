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
import java.util.Map;
import java.util.Set;
import org.apache.guacamole.idp.oidc.conf.OIDCClient;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.sign.RsaSigningKey;
import org.apache.guacamole.idp.oidc.token.IdTokenService;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.jws.JsonWebSignature;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests for RS256 ID token creation and claim mapping.
 */
public class IdTokenServiceTest {

    private static final String ISSUER = "https://guac.example.com/guacamole";
    private static final String CLIENT_ID = "dsm";

    private static OIDCClient createClient() {
        Set<String> redirectUris = new LinkedHashSet<>(
                Arrays.asList("https://nas.example.com"));
        Set<String> scopes = new LinkedHashSet<>(
                Arrays.asList("openid", "profile", "email"));
        return new OIDCClient(CLIENT_ID, "secret", redirectUris, scopes, false);
    }

    private static OIDCIdentity createIdentity() {
        return new OIDCIdentity("alice", "alice", "Alice Example",
                "alice@example.com");
    }

    @Test
    public void testSignedIdTokenVerifiesAndContainsClaims() throws Exception {
        RsaSigningKey key = TestKeys.generateSigningKey("test-kid");
        OIDCClient client = createClient();
        OIDCIdentity identity = createIdentity();
        long now = System.currentTimeMillis() / 1000L;

        String jwt = IdTokenService.createIdToken(ISSUER, 300, key, client,
                identity, "nonce-12345", now);

        // Verify JWS header and signature
        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(jwt);
        jws.setKey(key.getPublicKey());
        assertTrue(jws.verifySignature());
        assertEquals("RS256", jws.getAlgorithmHeaderValue());
        assertEquals("test-kid", jws.getKeyIdHeaderValue());

        // Verify claims using the public JWK params, as a relying party would
        Map<String, Object> jwkParams = key.getPublicJwkParams();
        RsaJsonWebKey publicJwk = new RsaJsonWebKey(jwkParams);
        JwtConsumer consumer = new JwtConsumerBuilder()
                .setRequireExpirationTime()
                .setRequireIssuedAt()
                .setRequireSubject()
                .setExpectedIssuer(ISSUER)
                .setExpectedAudience(CLIENT_ID)
                .setAllowedClockSkewInSeconds(30)
                .setVerificationKey(publicJwk.getKey())
                .build();

        JwtClaims claims = consumer.processToClaims(jwt);

        assertEquals(ISSUER, claims.getIssuer());
        assertEquals(CLIENT_ID, claims.getAudience().get(0));
        assertEquals("alice", claims.getSubject());
        assertEquals("alice", claims.getStringClaimValue("preferred_username"));
        assertEquals("alice", claims.getStringClaimValue("username"));
        assertEquals("Alice Example", claims.getStringClaimValue("name"));
        assertEquals("alice@example.com", claims.getStringClaimValue("email"));
        assertEquals("nonce-12345", claims.getStringClaimValue("nonce"));
        assertEquals(now, claims.getIssuedAt().getValue());
        assertEquals(now + 300, claims.getExpirationTime().getValue());
        assertNotNull(claims.getJwtId());

    }

    @Test
    public void testNonceOmittedWhenAbsent() throws Exception {
        RsaSigningKey key = TestKeys.generateSigningKey("test-kid");
        long now = System.currentTimeMillis() / 1000L;

        String jwt = IdTokenService.createIdToken(ISSUER, 300, key,
                createClient(), new OIDCIdentity("bob", "bob", null, null),
                null, now);

        JwtConsumer consumer = new JwtConsumerBuilder()
                .setExpectedIssuer(ISSUER)
                .setExpectedAudience(CLIENT_ID)
                .setVerificationKey(key.getPublicKey())
                .build();

        JwtClaims claims = consumer.processToClaims(jwt);
        assertNull(claims.getStringClaimValue("nonce"));
        assertNull(claims.getStringClaimValue("name"));
        assertNull(claims.getStringClaimValue("email"));

    }

    @Test
    public void testWrongAudienceIsRejected() throws Exception {
        RsaSigningKey key = TestKeys.generateSigningKey("test-kid");
        long now = System.currentTimeMillis() / 1000L;

        String jwt = IdTokenService.createIdToken(ISSUER, 300, key,
                createClient(), createIdentity(), null, now);

        JwtConsumer consumer = new JwtConsumerBuilder()
                .setExpectedIssuer(ISSUER)
                .setExpectedAudience("some-other-client")
                .setVerificationKey(key.getPublicKey())
                .build();

        try {
            consumer.processToClaims(jwt);
            fail("Expected token with wrong audience to be rejected");
        }
        catch (InvalidJwtException e) {
            // Expected
        }
    }

    @Test
    public void testExpiredTokenIsRejected() throws Exception {
        RsaSigningKey key = TestKeys.generateSigningKey("test-kid");
        long now = System.currentTimeMillis() / 1000L;

        String jwt = IdTokenService.createIdToken(ISSUER, -60, key,
                createClient(), createIdentity(), null, now);

        JwtConsumer consumer = new JwtConsumerBuilder()
                .setRequireExpirationTime()
                .setExpectedIssuer(ISSUER)
                .setExpectedAudience(CLIENT_ID)
                .setVerificationKey(key.getPublicKey())
                .build();

        try {
            consumer.processToClaims(jwt);
            fail("Expected expired token to be rejected");
        }
        catch (InvalidJwtException e) {
            // Expected
        }
    }

    @Test
    public void testTamperedTokenIsRejected() throws Exception {
        RsaSigningKey key = TestKeys.generateSigningKey("test-kid");
        long now = System.currentTimeMillis() / 1000L;

        String jwt = IdTokenService.createIdToken(ISSUER, 300, key,
                createClient(), createIdentity(), null, now);

        // Flip the final character of the signature
        char last = jwt.charAt(jwt.length() - 1);
        char replacement = last == 'A' ? 'B' : 'A';
        String tampered = jwt.substring(0, jwt.length() - 1) + replacement;

        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(tampered);
        jws.setKey(key.getPublicKey());
        assertTrue("Tampered token must not verify", !jws.verifySignature());

        JwtConsumer consumer = new JwtConsumerBuilder()
                .setExpectedIssuer(ISSUER)
                .setExpectedAudience(CLIENT_ID)
                .setVerificationKey(key.getPublicKey())
                .build();

        try {
            consumer.processToClaims(tampered);
            fail("Expected tampered token to be rejected");
        }
        catch (InvalidJwtException e) {
            // Expected
        }
    }

}
