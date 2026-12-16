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

package org.apache.guacamole.protocol;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.apache.guacamole.GuacamoleClientException;

/**
 * Constants and validation utilities for the "web" connection protocol. A web
 * connection does not establish a tunnel through guacd; launching it simply
 * directs the user's browser to the configured HTTP(S) URL.
 */
public final class WebProtocol {

    /**
     * The name of the web connection protocol.
     */
    public static final String NAME = "web";

    /**
     * The connection parameter containing the URL to which the user's browser
     * should be directed.
     */
    public static final String URL_PARAMETER = "url";

    /**
     * The connection parameter controlling whether the URL is opened within
     * the current browser tab or in a new tab.
     */
    public static final String OPEN_MODE_PARAMETER = "open_mode";

    /**
     * Value of the open_mode parameter that opens the URL within the current
     * browser tab. This is the default if open_mode is unspecified.
     */
    public static final String OPEN_MODE_SAME_TAB = "same-tab";

    /**
     * Value of the open_mode parameter that opens the URL in a new browser
     * tab.
     */
    public static final String OPEN_MODE_NEW_TAB = "new-tab";

    /**
     * The parameters of a web connection that are not sensitive and may be
     * exposed to users with READ permission in order to launch the
     * connection.
     */
    private static final Set<String> LAUNCH_PARAMETERS =
            Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
                    URL_PARAMETER,
                    OPEN_MODE_PARAMETER
            )));

    /**
     * This class contains only constants and static utilities and cannot be
     * instantiated.
     */
    private WebProtocol() {
    }

    /**
     * Returns whether the parameter having the given name is a non-sensitive
     * web connection launch parameter that may be exposed to users with READ
     * permission.
     *
     * @param name
     *     The name of the connection parameter to test.
     *
     * @return
     *     true if the given parameter is a launch parameter of a web
     *     connection, false otherwise.
     */
    public static boolean isLaunchParameter(String name) {
        return LAUNCH_PARAMETERS.contains(name);
    }

    /**
     * Returns the effective open mode for a web connection having the given
     * parameters. If the open_mode parameter is absent, empty, or has an
     * unrecognized value, OPEN_MODE_SAME_TAB is returned.
     *
     * @param parameters
     *     The parameters of the web connection, which may be null.
     *
     * @return
     *     The effective open mode of the web connection, either
     *     OPEN_MODE_SAME_TAB or OPEN_MODE_NEW_TAB.
     */
    public static String getOpenMode(Map<String, String> parameters) {

        String openMode = parameters != null
                ? parameters.get(OPEN_MODE_PARAMETER)
                : null;

        if (OPEN_MODE_NEW_TAB.equals(openMode))
            return OPEN_MODE_NEW_TAB;

        return OPEN_MODE_SAME_TAB;

    }

    /**
     * Validates the given connection URL, ensuring that it is a well-formed
     * HTTP or HTTPS URL with a hostname. Other schemes, such as javascript:,
     * data:, or file:, are rejected.
     *
     * @param url
     *     The URL to validate, which may be null.
     *
     * @throws GuacamoleClientException
     *     If the given URL is missing, malformed, or does not use the HTTP or
     *     HTTPS scheme.
     */
    public static void validateUrl(String url) throws GuacamoleClientException {

        if (url == null || url.trim().isEmpty())
            throw new GuacamoleClientException("Web connections must specify a URL.");

        URI uri;
        try {
            uri = new URI(url);
        }
        catch (URISyntaxException e) {
            throw new GuacamoleClientException(
                    "Web connection URL is not a valid URL: " + e.getMessage(), e);
        }

        String scheme = uri.getScheme();
        if (scheme == null
                || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)))
            throw new GuacamoleClientException(
                    "Web connection URLs must use the http:// or https:// scheme.");

        if (uri.getHost() == null || uri.getHost().isEmpty())
            throw new GuacamoleClientException(
                    "Web connection URLs must include a hostname.");

    }

    /**
     * Validates the given protocol and connection parameters. If the given
     * protocol is not the web protocol, this function does nothing. Otherwise,
     * the url and open_mode parameters are validated.
     *
     * @param protocol
     *     The protocol of the connection being validated, which may be null.
     *
     * @param parameters
     *     The parameters of the connection being validated, which may be null.
     *
     * @throws GuacamoleClientException
     *     If the given protocol is the web protocol and the provided
     *     parameters are not valid.
     */
    public static void validate(String protocol, Map<String, String> parameters)
            throws GuacamoleClientException {

        if (!NAME.equals(protocol))
            return;

        validateUrl(parameters != null ? parameters.get(URL_PARAMETER) : null);

        String openMode = parameters != null
                ? parameters.get(OPEN_MODE_PARAMETER)
                : null;

        if (openMode != null && !openMode.isEmpty()
                && !OPEN_MODE_SAME_TAB.equals(openMode)
                && !OPEN_MODE_NEW_TAB.equals(openMode))
            throw new GuacamoleClientException(
                    "Web connection open_mode must be either \""
                    + OPEN_MODE_SAME_TAB + "\" or \""
                    + OPEN_MODE_NEW_TAB + "\".");

    }

}
