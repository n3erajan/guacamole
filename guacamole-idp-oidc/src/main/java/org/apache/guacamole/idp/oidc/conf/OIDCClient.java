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

package org.apache.guacamole.idp.oidc.conf;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Immutable configuration of a single OIDC client (relying party) registered
 * with the Guacamole OIDC Identity Provider.
 */
public class OIDCClient {

    /**
     * The client ID used by the client when communicating with the IdP.
     */
    private final String clientId;

    /**
     * The client secret used to authenticate the client at the token endpoint.
     */
    private final String clientSecret;

    /**
     * The set of redirect URIs registered for the client. Comparison against
     * this set is exact.
     */
    private final Set<String> redirectUris;

    /**
     * The set of scopes allowed for the client.
     */
    private final Set<String> allowedScopes;

    /**
     * Whether PKCE (method S256) is required for authorization requests from
     * this client.
     */
    private final boolean pkceRequired;

    /**
     * Creates a new client with the given configuration.
     *
     * @param clientId
     *     The client ID of the client.
     *
     * @param clientSecret
     *     The client secret of the client.
     *
     * @param redirectUris
     *     The exact redirect URIs registered for the client.
     *
     * @param allowedScopes
     *     The scopes allowed for the client.
     *
     * @param pkceRequired
     *     Whether PKCE is required for the client.
     */
    public OIDCClient(String clientId, String clientSecret,
            Set<String> redirectUris, Set<String> allowedScopes,
            boolean pkceRequired) {
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.redirectUris = Collections.unmodifiableSet(
                new LinkedHashSet<>(redirectUris));
        this.allowedScopes = Collections.unmodifiableSet(
                new LinkedHashSet<>(allowedScopes));
        this.pkceRequired = pkceRequired;
    }

    /**
     * Returns the client ID of this client.
     *
     * @return
     *     The client ID.
     */
    public String getClientId() {
        return clientId;
    }

    /**
     * Returns the exact redirect URIs registered for this client.
     *
     * @return
     *     An unmodifiable set of registered redirect URIs.
     */
    public Set<String> getRedirectUris() {
        return redirectUris;
    }

    /**
     * Returns the scopes allowed for this client.
     *
     * @return
     *     An unmodifiable set of allowed scopes.
     */
    public Set<String> getAllowedScopes() {
        return allowedScopes;
    }

    /**
     * Returns whether this client requires PKCE.
     *
     * @return
     *     true if PKCE is required for this client, false otherwise.
     */
    public boolean isPkceRequired() {
        return pkceRequired;
    }

    /**
     * Returns whether the given redirect URI is registered for this client.
     * Matching is exact (including scheme, host, port, path, and query).
     *
     * @param redirectUri
     *     The redirect URI to test.
     *
     * @return
     *     true if the given redirect URI is registered for this client, false
     *     otherwise.
     */
    public boolean isRedirectUriAllowed(String redirectUri) {
        return redirectUri != null && redirectUris.contains(redirectUri);
    }

    /**
     * Returns whether all of the given scopes are allowed for this client.
     *
     * @param scopes
     *     The scopes to test.
     *
     * @return
     *     true if every scope is allowed for this client, false otherwise.
     */
    public boolean areScopesAllowed(Set<String> scopes) {
        return scopes != null && allowedScopes.containsAll(scopes);
    }

    /**
     * Verifies the given client secret against the configured secret using a
     * constant-time comparison.
     *
     * @param presentedSecret
     *     The client secret presented by the client, which may be null.
     *
     * @return
     *     true if the presented secret matches the configured secret, false
     *     otherwise.
     */
    public boolean verifySecret(String presentedSecret) {
        if (presentedSecret == null || clientSecret == null)
            return false;
        return MessageDigest.isEqual(
                clientSecret.getBytes(StandardCharsets.UTF_8),
                presentedSecret.getBytes(StandardCharsets.UTF_8));
    }

}
