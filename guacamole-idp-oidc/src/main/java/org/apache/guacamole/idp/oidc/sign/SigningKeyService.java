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

package org.apache.guacamole.idp.oidc.sign;

import com.google.inject.Inject;
import com.google.inject.Singleton;
import java.util.Collections;
import java.util.Map;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Service which lazily loads, caches, and publishes the RSA signing key used
 * by the OIDC Identity Provider.
 */
@Singleton
public class SigningKeyService {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(SigningKeyService.class);

    /**
     * The configuration service providing the signing key file and key ID.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * The cached signing key, or null if it has not yet been loaded.
     */
    private volatile RsaSigningKey signingKey;

    /**
     * Loads and caches the configured signing key.
     *
     * @return
     *     The configured signing key.
     *
     * @throws GuacamoleException
     *     If the signing key cannot be loaded.
     */
    public RsaSigningKey getSigningKey() throws GuacamoleException {

        RsaSigningKey current = signingKey;
        if (current != null)
            return current;

        synchronized (this) {
            current = signingKey;
            if (current != null)
                return current;

            current = RsaSigningKey.load(configuration.getSigningKeyFile(),
                    configuration.getSigningKeyId());
            signingKey = current;

            logger.info("Loaded OIDC IdP signing key (kid \"{}\", {} bits).",
                    current.getKeyId(), current.getKeySizeBits());

            return current;
        }

    }

    /**
     * Returns the JWKS document describing the public portion of the signing
     * key.
     *
     * @return
     *     A map representation of the JWKS document, ready for JSON
     *     serialization.
     *
     * @throws GuacamoleException
     *     If the signing key cannot be loaded.
     */
    public Map<String, Object> getJwks() throws GuacamoleException {
        return Collections.<String, Object>singletonMap("keys",
                Collections.singletonList(getSigningKey().getPublicJwkParams()));
    }

}
