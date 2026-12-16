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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;

/**
 * An issued OAuth 2.0 authorization code, bound to the client, redirect URI,
 * authenticated user, granted scopes, and optional nonce/PKCE challenge from
 * the authorization request.
 */
public class AuthorizationCode {

    /**
     * The authorization code value.
     */
    private final String code;

    /**
     * The client ID of the client that requested the code.
     */
    private final String clientId;

    /**
     * The redirect URI included in the authorization request.
     */
    private final String redirectUri;

    /**
     * The identity of the authenticated Guacamole user.
     */
    private final OIDCIdentity identity;

    /**
     * The granted scopes.
     */
    private final Set<String> scopes;

    /**
     * The nonce from the authorization request, if any.
     */
    private final String nonce;

    /**
     * The PKCE code challenge from the authorization request, if any.
     */
    private final String codeChallenge;

    /**
     * The PKCE code challenge method from the authorization request, if any.
     */
    private final String codeChallengeMethod;

    /**
     * The time at which this code was issued, in milliseconds since the epoch.
     */
    private final long issuedAtMillis;

    /**
     * The time at which this code expires, in milliseconds since the epoch.
     */
    private final long expiresAtMillis;

    /**
     * Creates a new authorization code with the given data.
     *
     * @param code
     *     The authorization code value.
     *
     * @param clientId
     *     The client ID of the client that requested the code.
     *
     * @param redirectUri
     *     The redirect URI included in the authorization request.
     *
     * @param identity
     *     The identity of the authenticated Guacamole user.
     *
     * @param scopes
     *     The granted scopes.
     *
     * @param nonce
     *     The nonce from the authorization request, or null if none was sent.
     *
     * @param codeChallenge
     *     The PKCE code challenge, or null if none was sent.
     *
     * @param codeChallengeMethod
     *     The PKCE code challenge method, or null if none was sent.
     *
     * @param issuedAtMillis
     *     The time at which the code was issued, in milliseconds since the
     *     epoch.
     *
     * @param expiresAtMillis
     *     The time at which the code expires, in milliseconds since the epoch.
     */
    public AuthorizationCode(String code, String clientId, String redirectUri,
            OIDCIdentity identity, Set<String> scopes, String nonce,
            String codeChallenge, String codeChallengeMethod,
            long issuedAtMillis, long expiresAtMillis) {
        this.code = code;
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.identity = identity;
        this.scopes = Collections.unmodifiableSet(new LinkedHashSet<>(scopes));
        this.nonce = nonce;
        this.codeChallenge = codeChallenge;
        this.codeChallengeMethod = codeChallengeMethod;
        this.issuedAtMillis = issuedAtMillis;
        this.expiresAtMillis = expiresAtMillis;
    }

    /**
     * Returns the authorization code value.
     *
     * @return
     *     The authorization code.
     */
    public String getCode() {
        return code;
    }

    /**
     * Returns the client ID of the client that requested the code.
     *
     * @return
     *     The client ID.
     */
    public String getClientId() {
        return clientId;
    }

    /**
     * Returns the redirect URI included in the authorization request.
     *
     * @return
     *     The redirect URI.
     */
    public String getRedirectUri() {
        return redirectUri;
    }

    /**
     * Returns the identity of the authenticated user.
     *
     * @return
     *     The user's identity.
     */
    public OIDCIdentity getIdentity() {
        return identity;
    }

    /**
     * Returns the granted scopes.
     *
     * @return
     *     An unmodifiable set of granted scopes.
     */
    public Set<String> getScopes() {
        return scopes;
    }

    /**
     * Returns the nonce from the authorization request, if any.
     *
     * @return
     *     The nonce, or null if none was sent.
     */
    public String getNonce() {
        return nonce;
    }

    /**
     * Returns the PKCE code challenge from the authorization request, if any.
     *
     * @return
     *     The code challenge, or null if none was sent.
     */
    public String getCodeChallenge() {
        return codeChallenge;
    }

    /**
     * Returns the PKCE code challenge method from the authorization request,
     * if any.
     *
     * @return
     *     The code challenge method, or null if none was sent.
     */
    public String getCodeChallengeMethod() {
        return codeChallengeMethod;
    }

    /**
     * Returns the time at which this code was issued, in milliseconds since the
     * epoch.
     *
     * @return
     *     The issue time, in milliseconds since the epoch.
     */
    public long getIssuedAtMillis() {
        return issuedAtMillis;
    }

    /**
     * Returns the time at which this code expires, in milliseconds since the
     * epoch.
     *
     * @return
     *     The expiration time, in milliseconds since the epoch.
     */
    public long getExpiresAtMillis() {
        return expiresAtMillis;
    }

    /**
     * Returns whether this code has expired at the given time.
     *
     * @param nowMillis
     *     The current time, in milliseconds since the epoch.
     *
     * @return
     *     true if this code has expired, false otherwise.
     */
    public boolean isExpired(long nowMillis) {
        return nowMillis >= expiresAtMillis;
    }

}
