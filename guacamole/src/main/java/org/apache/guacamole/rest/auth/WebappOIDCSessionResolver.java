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

package org.apache.guacamole.rest.auth;

import com.google.inject.Inject;
import com.google.inject.Singleton;
import java.util.Map;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.GuacamoleSecurityException;
import org.apache.guacamole.GuacamoleSession;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.session.OIDCSessionResolver;
import org.apache.guacamole.net.auth.AuthenticatedUser;
import org.apache.guacamole.net.auth.User;
import org.apache.guacamole.net.auth.UserContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Webapp implementation of OIDCSessionResolver which resolves Guacamole auth
 * tokens using the webapp's internal token-to-session map and reads user
 * profile attributes from the user's own UserContext.
 */
@Singleton
public class WebappOIDCSessionResolver implements OIDCSessionResolver {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(WebappOIDCSessionResolver.class);

    /**
     * Service for authenticating users and managing their Guacamole sessions.
     */
    @Inject
    private AuthenticationService authenticationService;

    /**
     * Returns the given attribute value with surrounding whitespace removed,
     * or null if the value is null or blank.
     *
     * @param value
     *     The value to trim.
     *
     * @return
     *     The trimmed value, or null if null or blank.
     */
    private static String trimToNull(String value) {
        if (value == null)
            return null;
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    @Override
    public OIDCIdentity resolveSession(String authToken) throws GuacamoleException {

        if (authToken == null || authToken.isEmpty())
            return null;

        GuacamoleSession session;
        try {
            session = authenticationService.getGuacamoleSession(authToken);
        }
        catch (GuacamoleSecurityException e) {
            return null;
        }

        if (session == null || !session.isValid())
            return null;

        AuthenticatedUser authenticatedUser = session.getAuthenticatedUser();
        if (authenticatedUser == null)
            return null;

        String username = authenticatedUser.getIdentifier();
        if (username == null || username.isEmpty())
            return null;

        // Profile claims are optional; failure to read them must not prevent
        // authentication or issuance of an ID token
        String fullName = null;
        String email = null;
        try {
            if (authenticatedUser.getAuthenticationProvider() != null) {
                String providerId = authenticatedUser.getAuthenticationProvider().getIdentifier();
                if (providerId != null) {
                    UserContext userContext = session.getUserContext(providerId);
                    User self = userContext.self();
                    if (self != null) {
                        Map<String, String> attributes = self.getAttributes();
                        if (attributes != null) {
                            fullName = trimToNull(attributes.get(User.Attribute.FULL_NAME));
                            email = trimToNull(attributes.get(User.Attribute.EMAIL_ADDRESS));
                        }
                    }
                }
            }
        }
        catch (GuacamoleException e) {
            logger.debug("Unable to retrieve profile attributes for user \"{}\": {}",
                    username, e.getMessage());
        }

        return new OIDCIdentity(username, username, fullName, email);

    }

}
