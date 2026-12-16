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

import java.util.Objects;

/**
 * Immutable identity information about an authenticated Guacamole user, as
 * used to populate OIDC ID token and UserInfo claims.
 */
public class OIDCIdentity {

    /**
     * The subject identifier ("sub") of the user.
     */
    private final String subject;

    /**
     * The Guacamole username of the user.
     */
    private final String username;

    /**
     * The full name of the user, if known.
     */
    private final String name;

    /**
     * The email address of the user, if known.
     */
    private final String email;

    /**
     * Creates a new identity with the given user information.
     *
     * @param subject
     *     The subject identifier ("sub") of the user.
     *
     * @param username
     *     The Guacamole username of the user.
     *
     * @param name
     *     The full name of the user, or null if unknown.
     *
     * @param email
     *     The email address of the user, or null if unknown.
     */
    public OIDCIdentity(String subject, String username, String name, String email) {
        this.subject = subject;
        this.username = username;
        this.name = name;
        this.email = email;
    }

    /**
     * Returns the subject identifier ("sub") of the user.
     *
     * @return
     *     The subject identifier.
     */
    public String getSubject() {
        return subject;
    }

    /**
     * Returns the Guacamole username of the user.
     *
     * @return
     *     The username.
     */
    public String getUsername() {
        return username;
    }

    /**
     * Returns the full name of the user, if known.
     *
     * @return
     *     The full name, or null if unknown.
     */
    public String getName() {
        return name;
    }

    /**
     * Returns the email address of the user, if known.
     *
     * @return
     *     The email address, or null if unknown.
     */
    public String getEmail() {
        return email;
    }

    @Override
    public boolean equals(Object other) {

        if (this == other)
            return true;

        if (!(other instanceof OIDCIdentity))
            return false;

        OIDCIdentity identity = (OIDCIdentity) other;
        return Objects.equals(subject, identity.subject)
                && Objects.equals(username, identity.username)
                && Objects.equals(name, identity.name)
                && Objects.equals(email, identity.email);

    }

    @Override
    public int hashCode() {
        return Objects.hash(subject, username, name, email);
    }

}
