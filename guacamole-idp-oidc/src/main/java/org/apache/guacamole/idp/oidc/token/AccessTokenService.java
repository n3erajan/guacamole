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
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.LongSupplier;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;

/**
 * Service for issuing and validating opaque OAuth 2.0 access tokens used to
 * authenticate requests to the OIDC UserInfo endpoint.
 */
@Singleton
public class AccessTokenService {

    /**
     * The minimum amount of time between sweeps of expired tokens, in
     * milliseconds.
     */
    private static final long SWEEP_INTERVAL_MILLIS = 60000L;

    /**
     * All outstanding access tokens, keyed by token value.
     */
    private final ConcurrentMap<String, AccessToken> tokens =
            new ConcurrentHashMap<>();

    /**
     * The configuration service providing the access token validity period,
     * or null if this service was created with a fixed validity period.
     */
    private final OIDCIdPConfiguration configuration;

    /**
     * The fixed validity period used when no configuration service was
     * provided, in milliseconds.
     */
    private final long fixedValidityMillis;

    /**
     * Source of the current time, in milliseconds since the epoch.
     */
    private final LongSupplier clock;

    /**
     * The time at which expired tokens were last swept, in milliseconds since
     * the epoch.
     */
    private volatile long lastSweepMillis;

    /**
     * Creates a new access token service configured by the given configuration
     * service.
     *
     * @param configuration
     *     The configuration service providing the access token validity
     *     period.
     */
    @Inject
    public AccessTokenService(OIDCIdPConfiguration configuration) {
        this.configuration = configuration;
        this.fixedValidityMillis = 0;
        this.clock = System::currentTimeMillis;
        this.lastSweepMillis = this.clock.getAsLong();
    }

    /**
     * Creates a new access token service with a fixed validity period and
     * clock. Intended for tests.
     *
     * @param validityMillis
     *     The validity period of issued tokens, in milliseconds. Must be
     *     positive.
     *
     * @param clock
     *     Source of the current time, in milliseconds since the epoch.
     */
    public AccessTokenService(long validityMillis, LongSupplier clock) {

        if (validityMillis <= 0)
            throw new IllegalArgumentException("Access token validity must be positive.");

        this.configuration = null;
        this.fixedValidityMillis = validityMillis;
        this.clock = clock;
        this.lastSweepMillis = clock.getAsLong();

    }

    /**
     * Removes all expired tokens from the map if enough time has elapsed since
     * the last sweep.
     */
    private void sweepExpiredTokens() {

        long now = clock.getAsLong();
        if (now - lastSweepMillis < SWEEP_INTERVAL_MILLIS)
            return;
        lastSweepMillis = now;

        Iterator<Map.Entry<String, AccessToken>> entries =
                tokens.entrySet().iterator();
        while (entries.hasNext()) {
            AccessToken token = entries.next().getValue();
            if (token.isExpired(now))
                entries.remove();
        }

    }

    /**
     * Returns the configured access token validity period, in milliseconds.
     *
     * @return
     *     The access token validity period, in milliseconds.
     *
     * @throws GuacamoleException
     *     If the configured validity period is invalid.
     */
    private long getValidityMillis() throws GuacamoleException {
        if (configuration != null)
            return configuration.getAccessTokenValidity() * 1000L;
        return fixedValidityMillis;
    }

    /**
     * Issues a new opaque access token bound to the given client, user, and
     * scopes.
     *
     * @param clientId
     *     The client ID of the client the token is issued to.
     *
     * @param identity
     *     The identity of the authenticated Guacamole user.
     *
     * @param scopes
     *     The granted scopes.
     *
     * @return
     *     The opaque access token value.
     *
     * @throws GuacamoleException
     *     If the configured access token validity period is invalid.
     */
    public String issue(String clientId, OIDCIdentity identity,
            Set<String> scopes) throws GuacamoleException {

        sweepExpiredTokens();

        long now = clock.getAsLong();
        long expiresAt = now + getValidityMillis();

        String token;
        do {
            token = TokenGenerator.generateToken(32);
        }
        while (tokens.putIfAbsent(token, new AccessToken(token, clientId,
                identity, scopes, now, expiresAt)) != null);

        return token;

    }

    /**
     * Validates the given access token, returning the associated token data if
     * the token is known and has not expired. Expired tokens are evicted.
     *
     * @param token
     *     The access token to validate. This may be null.
     *
     * @return
     *     The token data for the given access token, or null if the token is
     *     unknown or expired.
     */
    public AccessToken validate(String token) {

        if (token == null)
            return null;

        AccessToken accessToken = tokens.get(token);
        if (accessToken == null)
            return null;

        if (accessToken.isExpired(clock.getAsLong())) {
            tokens.remove(token, accessToken);
            return null;
        }

        return accessToken;

    }

}
