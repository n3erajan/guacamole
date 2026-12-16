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
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;

/**
 * Service for issuing, consuming, and expiring single-use OAuth 2.0
 * authorization codes. Codes are short-lived (60 seconds by default) and are
 * removed from memory the first time they are consumed, regardless of whether
 * validation of the consuming request succeeds.
 */
@Singleton
public class AuthorizationCodeService {

    /**
     * The maximum amount of time an authorization code remains valid, in
     * milliseconds.
     */
    public static final long DEFAULT_CODE_VALIDITY_MILLIS = 60000L;

    /**
     * The minimum amount of time between sweeps of expired codes, in
     * milliseconds.
     */
    private static final long SWEEP_INTERVAL_MILLIS = 60000L;

    /**
     * All outstanding authorization codes, keyed by code value.
     */
    private final ConcurrentMap<String, AuthorizationCode> codes =
            new ConcurrentHashMap<>();

    /**
     * The validity period of generated codes, in milliseconds.
     */
    private final long codeValidityMillis;

    /**
     * Source of the current time, in milliseconds since the epoch.
     */
    private final LongSupplier clock;

    /**
     * The time at which expired codes were last swept, in milliseconds since
     * the epoch.
     */
    private volatile long lastSweepMillis;

    /**
     * Creates a new authorization code service with the default validity
     * period of 60 seconds.
     */
    @Inject
    public AuthorizationCodeService() {
        this(DEFAULT_CODE_VALIDITY_MILLIS, System::currentTimeMillis);
    }

    /**
     * Creates a new authorization code service with the given validity period
     * and clock. Intended for tests.
     *
     * @param codeValidityMillis
     *     The validity period of generated codes, in milliseconds. Must be
     *     positive.
     *
     * @param clock
     *     Source of the current time, in milliseconds since the epoch.
     */
    public AuthorizationCodeService(long codeValidityMillis, LongSupplier clock) {

        if (codeValidityMillis <= 0)
            throw new IllegalArgumentException("Authorization code validity must be positive.");

        this.codeValidityMillis = codeValidityMillis;
        this.clock = clock;
        this.lastSweepMillis = clock.getAsLong();

    }

    /**
     * Removes all expired codes from the map if enough time has elapsed since
     * the last sweep.
     */
    private void sweepExpiredCodes() {

        long now = clock.getAsLong();
        if (now - lastSweepMillis < SWEEP_INTERVAL_MILLIS)
            return;
        lastSweepMillis = now;

        Iterator<Map.Entry<String, AuthorizationCode>> entries =
                codes.entrySet().iterator();
        while (entries.hasNext()) {
            AuthorizationCode code = entries.next().getValue();
            if (code.isExpired(now))
                entries.remove();
        }

    }

    /**
     * Issues a new single-use authorization code bound to the given client,
     * redirect URI, user, scopes, and optional nonce/PKCE challenge.
     *
     * @param clientId
     *     The client ID of the client requesting authorization.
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
     * @return
     *     The newly-issued authorization code value.
     */
    public String create(String clientId, String redirectUri, OIDCIdentity identity,
            Set<String> scopes, String nonce, String codeChallenge,
            String codeChallengeMethod) {

        sweepExpiredCodes();

        long now = clock.getAsLong();
        long expiresAt = now + codeValidityMillis;

        String code;
        do {
            code = TokenGenerator.generateToken(32);
        }
        while (codes.putIfAbsent(code, new AuthorizationCode(code, clientId,
                redirectUri, identity, scopes, nonce, codeChallenge,
                codeChallengeMethod, now, expiresAt)) != null);

        return code;

    }

    /**
     * Consumes the authorization code with the given value. The code is
     * permanently removed from memory whether or not it has expired, ensuring
     * that authorization codes can be used at most once.
     *
     * @param code
     *     The authorization code value to consume.
     *
     * @return
     *     The consumed authorization code, or null if the code is unknown or
     *     has expired.
     */
    public AuthorizationCode consume(String code) {

        if (code == null)
            return null;

        AuthorizationCode authorizationCode = codes.remove(code);
        if (authorizationCode == null)
            return null;

        if (authorizationCode.isExpired(clock.getAsLong()))
            return null;

        return authorizationCode;

    }

}
