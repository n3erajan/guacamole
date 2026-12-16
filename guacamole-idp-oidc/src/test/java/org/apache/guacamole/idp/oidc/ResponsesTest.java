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

package org.apache.guacamole.idp.oidc;

import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.guacamole.idp.oidc.rest.Responses;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Tests for OIDC response helper utilities.
 */
public class ResponsesTest {

    @Test
    public void testAppendQueryParametersPreservesExistingQuery() {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("code", "a b+c");
        params.put("state", "xyz");

        assertEquals("https://app.example.com/cb?code=a+b%2Bc&state=xyz",
                Responses.appendQueryParameters("https://app.example.com/cb", params));
        assertEquals("https://app.example.com/cb?foo=bar&code=a+b%2Bc&state=xyz",
                Responses.appendQueryParameters("https://app.example.com/cb?foo=bar", params));
    }

    @Test
    public void testAppendQueryParametersSkipsNullValues() {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("error", "invalid_request");
        params.put("state", null);
        assertEquals("https://app.example.com/cb?error=invalid_request",
                Responses.appendQueryParameters("https://app.example.com/cb", params));
        assertEquals("https://app.example.com/cb",
                Responses.appendQueryParameters("https://app.example.com/cb", new LinkedHashMap<>()));
    }

    @Test
    public void testHtmlEscape() {
        assertEquals("&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
                Responses.htmlEscape("<script>alert(\"x\" & 'y')</script>"));
        assertEquals("", Responses.htmlEscape(null));
    }

    @Test
    public void testErrorMap() {
        Map<String, Object> error = Responses.errorMap("invalid_request", "Missing code");
        assertEquals("invalid_request", error.get("error"));
        assertEquals("Missing code", error.get("error_description"));

        Map<String, Object> noDescription = Responses.errorMap("server_error", null);
        assertEquals("server_error", noDescription.get("error"));
        assertFalse(noDescription.containsKey("error_description"));
        assertTrue(Responses.errorMap("x", "y").containsKey("error_description"));
    }

}
