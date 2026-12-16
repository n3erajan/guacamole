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

import com.google.inject.Inject;
import com.google.inject.Singleton;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.OIDCClient;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.sign.RsaSigningKey;
import org.apache.guacamole.idp.oidc.sign.SigningKeyService;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.NumericDate;

/**
 * Service which creates RS256-signed OpenID Connect ID tokens for
 * authenticated Guacamole users.
 */
@Singleton
public class IdTokenService {

    /**
     * The configuration service providing the issuer and token validity.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * Service providing the RSA signing key.
     */
    @Inject
    private SigningKeyService signingKeyService;

    /**
     * Creates a new ID token service.
     */
    public IdTokenService() {
    }

    /**
     * Creates and signs an ID token for the given client and authenticated
     * user.
     *
     * @param client
     *     The client to which the ID token will be issued.
     *
     * @param identity
     *     The identity of the authenticated Guacamole user.
     *
     * @param nonce
     *     The nonce from the authorization request, or null if none was sent.
     *
     * @return
     *     The compact serialization of the signed ID token.
     *
     * @throws GuacamoleException
     *     If the ID token cannot be created or signed due to a configuration
     *     error.
     */
    public String createIdToken(OIDCClient client, OIDCIdentity identity,
            String nonce) throws GuacamoleException {
        return createIdToken(
                configuration.getIssuer(),
                configuration.getIDTokenValidity(),
                signingKeyService.getSigningKey(),
                client, identity, nonce,
                System.currentTimeMillis() / 1000L);
    }

    /**
     * Creates and signs an RS256 ID token with the given issuer, validity
     * period, signing key, and issue time.
     *
     * @param issuer
     *     The issuer URL to include as the "iss" claim.
     *
     * @param validitySeconds
     *     The lifetime of the token, in seconds.
     *
     * @param signingKey
     *     The RSA signing key to sign the token with.
     *
     * @param client
     *     The client to which the ID token will be issued.
     *
     * @param identity
     *     The identity of the authenticated Guacamole user.
     *
     * @param nonce
     *     The nonce from the authorization request, or null if none was sent.
     *
     * @param nowSeconds
     *     The current time, in seconds since the epoch, used as "iat".
     *
     * @return
     *     The compact serialization of the signed ID token.
     *
     * @throws GuacamoleException
     *     If the claims cannot be signed.
     */
    public static String createIdToken(String issuer, int validitySeconds,
            RsaSigningKey signingKey, OIDCClient client, OIDCIdentity identity,
            String nonce, long nowSeconds) throws GuacamoleException {

        JwtClaims claims = new JwtClaims();
        claims.setIssuer(issuer);
        claims.setSubject(identity.getSubject());
        claims.setAudience(client.getClientId());
        claims.setIssuedAt(NumericDate.fromSeconds(nowSeconds));
        claims.setExpirationTime(NumericDate.fromSeconds(
                nowSeconds + validitySeconds));
        claims.setGeneratedJwtId();

        // Guacamole-specific username claims
        claims.setClaim("preferred_username", identity.getUsername());
        claims.setClaim("username", identity.getUsername());

        // Optional profile/email claims
        if (identity.getName() != null)
            claims.setClaim("name", identity.getName());
        if (identity.getEmail() != null)
            claims.setClaim("email", identity.getEmail());

        // Include nonce when provided by the client
        if (nonce != null && !nonce.isEmpty())
            claims.setClaim("nonce", nonce);

        return signingKey.sign(claims);

    }

}
