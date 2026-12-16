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

package org.apache.guacamole.idp.oidc.auth;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Utility for setting, clearing, and reading the optional Guacamole
 * authentication cookie used by the OIDC Identity Provider. Guacamole's web
 * client normally transports its opaque auth token only in the localStorage
 * and "Guacamole-Token" header, neither of which is available to a browser
 * redirected to "/oidc/authorize" from another site. When the OIDC IdP is
 * enabled, the same opaque auth token is additionally mirrored into an
 * HttpOnly, SameSite=Lax cookie scoped to the Guacamole context path.
 */
public final class AuthCookie {

    /**
     * The name of the authentication cookie.
     */
    public static final String NAME = "GUACAMOLE_AUTH_TOKEN";

    /**
     * This utility class is not intended to be instantiated.
     */
    private AuthCookie() {
    }

    /**
     * Returns whether the given request was made over HTTPS, taking the
     * X-Forwarded-Proto header into account for reverse-proxy deployments.
     *
     * @param request
     *     The request being handled.
     *
     * @return
     *     true if the request is considered secure, false otherwise.
     */
    private static boolean isSecure(HttpServletRequest request) {

        if (request.isSecure())
            return true;

        String forwardedProto = request.getHeader("X-Forwarded-Proto");
        if (forwardedProto != null) {
            int comma = forwardedProto.indexOf(',');
            if (comma != -1)
                forwardedProto = forwardedProto.substring(0, comma);
            return "https".equalsIgnoreCase(forwardedProto.trim());
        }

        return false;

    }

    /**
     * Returns the cookie path corresponding to the Guacamole web application
     * context.
     *
     * @param request
     *     The request being handled.
     *
     * @return
     *     The cookie path for the Guacamole context.
     */
    private static String getCookiePath(HttpServletRequest request) {
        String contextPath = request.getContextPath();
        if (contextPath == null || contextPath.isEmpty())
            return "/";
        return contextPath;
    }

    /**
     * Builds the value of a Set-Cookie header for the authentication cookie.
     *
     * @param request
     *     The request being handled.
     *
     * @param value
     *     The value of the cookie, or an empty string to delete it.
     *
     * @param maxAge
     *     The Max-Age attribute of the cookie, or a negative value to create a
     *     session cookie without Max-Age.
     *
     * @return
     *     The full Set-Cookie header value.
     */
    private static String buildCookie(HttpServletRequest request,
            String value, int maxAge) {

        StringBuilder cookie = new StringBuilder();
        cookie.append(NAME).append("=").append(value);
        cookie.append("; Path=").append(getCookiePath(request));
        cookie.append("; HttpOnly");
        cookie.append("; SameSite=Lax");

        if (maxAge >= 0)
            cookie.append("; Max-Age=").append(maxAge);

        if (isSecure(request))
            cookie.append("; Secure");

        return cookie.toString();

    }

    /**
     * Sets the authentication cookie on the given response, mirroring the
     * given Guacamole authentication token into an HttpOnly, SameSite=Lax
     * session cookie scoped to the Guacamole context path.
     *
     * @param request
     *     The request being handled.
     *
     * @param response
     *     The response on which to set the cookie.
     *
     * @param authToken
     *     The opaque Guacamole auth token to store in the cookie.
     */
    public static void set(HttpServletRequest request,
            HttpServletResponse response, String authToken) {
        response.addHeader("Set-Cookie", buildCookie(request, authToken, -1));
    }

    /**
     * Clears the authentication cookie on the given response.
     *
     * @param request
     *     The request being handled.
     *
     * @param response
     *     The response on which to clear the cookie.
     */
    public static void clear(HttpServletRequest request,
            HttpServletResponse response) {
        response.addHeader("Set-Cookie", buildCookie(request, "", 0));
    }

    /**
     * Returns the value of the authentication cookie within the given
     * request, if present.
     *
     * @param request
     *     The request to read the cookie from.
     *
     * @return
     *     The value of the authentication cookie, or null if no such cookie
     *     is present or the cookie is empty.
     */
    public static String get(HttpServletRequest request) {

        Cookie[] cookies = request.getCookies();
        if (cookies == null)
            return null;

        for (Cookie cookie : cookies) {
            if (NAME.equals(cookie.getName())) {
                String value = cookie.getValue();
                if (value != null && !value.isEmpty())
                    return value;
            }
        }

        return null;

    }

}
