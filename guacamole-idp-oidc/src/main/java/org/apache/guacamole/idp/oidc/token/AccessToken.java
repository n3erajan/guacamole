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
 * An opaque OAuth 2.0 access token issued by the Guacamole OIDC Identity
 * Provider, bound to the authenticated user and granted scopes.
 */
public class AccessToken {

    /**
     * The opaque access token value.
     */
    private final String token;

    /**
     * The client ID of the client the token was issued to.
     */
    private final String clientId;

    /**
     * The identity of the authenticated Guacamole user.
     */
    private final OIDCIdentity identity;

    /**
     * The granted scopes.
     */
    private final Set<String> scopes;

    /**
     * The time at which the token was issued, in milliseconds since the epoch.
     */
    private final long issuedAtMillis;

    /**
     * The time at which the token expires, in milliseconds since the epoch.
     */
    private final long expiresAtMillis;

    /**
     * Creates a new access token with the given data.
     *
     * @param token
     *     The opaque access token value.
     *
     * @param clientId
     *     The client ID of the client the token was issued to.
     *
     * @param identity
     *     The identity of the authenticated Guacamole user.
     *
     * @param scopes
     *     The granted scopes.
     *
     * @param issuedAtMillis
     *     The time at which the token was issued, in milliseconds since the
     *     epoch.
     *
     * @param expiresAtMillis
     *     The time at which the token expires, in milliseconds since the epoch.
     */
    public AccessToken(String token, String clientId, OIDCIdentity identity,
            Set<String> scopes, long issuedAtMillis, long expiresAtMillis) {
        this.token = token;
        this.clientId = clientId;
        this.identity = identity;
        this.scopes = Collections.unmodifiableSet(new LinkedHashSet<>(scopes));
        this.issuedAtMillis = issuedAtMillis;
        this.expiresAtMillis = expiresAtMillis;
    }

    /**
     * Returns the opaque access token value.
     *
     * @return
     *     The access token value.
     */
    public String getToken() {
        return token;
    }

    /**
     * Returns the client ID of the client the token was issued to.
     *
     * @return
     *     The client ID.
     */
    public String getClientId() {
        return clientId;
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
     * Returns the time at which the token was issued, in milliseconds since the
     * epoch.
     *
     * @return
     *     The issue time, in milliseconds since the epoch.
     */
    public long getIssuedAtMillis() {
        return issuedAtMillis;
    }

    /**
     * Returns the time at which the token expires, in milliseconds since the
     * epoch.
     *
     * @return
     *     The expiration time, in milliseconds since the epoch.
     */
    public long getExpiresAtMillis() {
        return expiresAtMillis;
    }

    /**
     * Returns whether this token has expired at the given time.
     *
     * @param nowMillis
     *     The current time, in milliseconds since the epoch.
     *
     * @return
     *     true if this token has expired, false otherwise.
     */
    public boolean isExpired(long nowMillis) {
        return nowMillis >= expiresAtMillis;
    }

}
