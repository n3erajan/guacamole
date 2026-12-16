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

import java.util.HashMap;
import java.util.Map;
import org.apache.guacamole.GuacamoleClientException;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the web connection protocol validation utilities.
 */
public class WebProtocolTest {

    /**
     * Returns a parameter map containing the given url and open mode.
     *
     * @param url
     *     The url parameter value, or null to omit the parameter.
     *
     * @param openMode
     *     The open_mode parameter value, or null to omit the parameter.
     *
     * @return
     *     A new map containing the provided parameters.
     */
    private Map<String, String> parameters(String url, String openMode) {
        Map<String, String> parameters = new HashMap<>();
        if (url != null)
            parameters.put(WebProtocol.URL_PARAMETER, url);
        if (openMode != null)
            parameters.put(WebProtocol.OPEN_MODE_PARAMETER, openMode);
        return parameters;
    }

    /**
     * Verifies that valid HTTP and HTTPS URLs are accepted.
     */
    @Test
    public void testValidUrlsAccepted() throws GuacamoleClientException {
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", null));
        WebProtocol.validate(WebProtocol.NAME, parameters("http://nas.example.com:5000", "same-tab"));
        WebProtocol.validate(WebProtocol.NAME, parameters("HTTPS://nas.example.com/path?x=1#frag", "new-tab"));
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", ""));
    }

    /**
     * Verifies that dangerous and unsupported URL schemes are rejected.
     */
    @Test
    public void testUnsupportedSchemesRejected() {
        for (String url : new String[] {
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://nas.example.com/file",
            "//nas.example.com",
            "/relative/path"
        }) {
            try {
                WebProtocol.validate(WebProtocol.NAME, parameters(url, null));
                Assert.fail("URL should be rejected: " + url);
            }
            catch (GuacamoleClientException e) {
                // Expected
            }
        }
    }

    /**
     * Verifies that missing, malformed, or hostless URLs are rejected.
     */
    @Test
    public void testMissingAndMalformedUrlsRejected() {
        for (String url : new String[] {
            null,
            "",
            "   ",
            "https://",
            "http:///path",
            "https://exa mple.com",
            "not a url"
        }) {
            try {
                WebProtocol.validate(WebProtocol.NAME, parameters(url, null));
                Assert.fail("URL should be rejected: " + url);
            }
            catch (GuacamoleClientException e) {
                // Expected
            }
        }

        // Missing parameter map entirely
        try {
            WebProtocol.validate(WebProtocol.NAME, null);
            Assert.fail("Null parameters should be rejected for web connections.");
        }
        catch (GuacamoleClientException e) {
            // Expected
        }
    }

    /**
     * Verifies that only supported open_mode values are accepted.
     */
    @Test
    public void testOpenModeValidation() throws GuacamoleClientException {
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", null));
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", ""));
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", "same-tab"));
        WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", "new-tab"));

        try {
            WebProtocol.validate(WebProtocol.NAME, parameters("https://nas.example.com", "popup"));
            Assert.fail("Unsupported open_mode should be rejected.");
        }
        catch (GuacamoleClientException e) {
            // Expected
        }
    }

    /**
     * Verifies that validation of non-web protocols does not impose web
     * connection constraints.
     */
    @Test
    public void testOtherProtocolsUnaffected() throws GuacamoleClientException {
        Map<String, String> parameters = new HashMap<>();
        parameters.put("hostname", "nas.example.com");
        WebProtocol.validate("rdp", parameters);
        WebProtocol.validate(null, parameters);
    }

    /**
     * Verifies that open_mode defaults to same-tab when unspecified or invalid.
     */
    @Test
    public void testEffectiveOpenMode() {
        Assert.assertEquals(WebProtocol.OPEN_MODE_SAME_TAB, WebProtocol.getOpenMode(null));
        Assert.assertEquals(WebProtocol.OPEN_MODE_SAME_TAB, WebProtocol.getOpenMode(parameters(null, null)));
        Assert.assertEquals(WebProtocol.OPEN_MODE_SAME_TAB, WebProtocol.getOpenMode(parameters(null, "")));
        Assert.assertEquals(WebProtocol.OPEN_MODE_SAME_TAB, WebProtocol.getOpenMode(parameters(null, "same-tab")));
        Assert.assertEquals(WebProtocol.OPEN_MODE_SAME_TAB, WebProtocol.getOpenMode(parameters(null, "invalid")));
        Assert.assertEquals(WebProtocol.OPEN_MODE_NEW_TAB, WebProtocol.getOpenMode(parameters(null, "new-tab")));
    }

    /**
     * Verifies which parameters are exposed to READ-only users.
     */
    @Test
    public void testLaunchParameters() {
        Assert.assertTrue(WebProtocol.isLaunchParameter(WebProtocol.URL_PARAMETER));
        Assert.assertTrue(WebProtocol.isLaunchParameter(WebProtocol.OPEN_MODE_PARAMETER));
        Assert.assertFalse(WebProtocol.isLaunchParameter("password"));
        Assert.assertFalse(WebProtocol.isLaunchParameter(null));
    }

}
