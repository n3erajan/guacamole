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

package org.apache.guacamole.idp.oidc.session;

import org.apache.guacamole.GuacamoleException;

/**
 * Resolves a Guacamole authentication token to the identity of the currently
 * authenticated Guacamole user. Implementations are provided by the Guacamole
 * web application, as the token-to-session mapping is internal to the webapp.
 */
public interface OIDCSessionResolver {

    /**
     * Resolves the given Guacamole authentication token to the identity of the
     * authenticated user. Implementations must not log the token.
     *
     * @param authToken
     *     The Guacamole authentication token, as obtained from the auth cookie
     *     or a query parameter. This may be null.
     *
     * @return
     *     The identity of the authenticated user, or null if the token is
     *     missing, invalid, or expired.
     *
     * @throws GuacamoleException
     *     If an unexpected error occurs while resolving the session.
     */
    OIDCIdentity resolveSession(String authToken) throws GuacamoleException;

}
