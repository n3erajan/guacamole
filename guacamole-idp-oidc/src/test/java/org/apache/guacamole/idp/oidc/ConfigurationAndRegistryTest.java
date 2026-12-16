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

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.ClientRegistry;
import org.apache.guacamole.idp.oidc.conf.OIDCClient;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests for OIDC IdP configuration parsing and the client registry.
 */
public class ConfigurationAndRegistryTest {

    private static TestEnvironment createEnvironment() {
        return new TestEnvironment()
                .set("oidc-idp-enabled", "true")
                .set("oidc-idp-issuer", "https://guac.example.com/guacamole/")
                .set("oidc-idp-clients", "dsm, app2")
                .set("oidc-idp-client.dsm.secret", "dsm-secret")
                .set("oidc-idp-client.dsm.redirect-uris",
                        "https://nas.example.com, https://nas.example.com/sso/callback")
                .set("oidc-idp-client.dsm.scopes", "openid profile email")
                .set("oidc-idp-client.dsm.require-pkce", "false")
                .set("oidc-idp-client.app2.id", "custom-app")
                .set("oidc-idp-client.app2.secret", "app2-secret")
                .set("oidc-idp-client.app2.redirect-uris", "https://app2.example.com/cb")
                .set("oidc-idp-client.app2.require-pkce", "true");
    }

    @Test
    public void testConfigurationParsing() throws Exception {

        OIDCIdPConfiguration configuration =
                new OIDCIdPConfiguration(createEnvironment());

        assertTrue(configuration.isEnabled());
        assertEquals("https://guac.example.com/guacamole", configuration.getIssuer());
        assertEquals("https://guac.example.com/guacamole/oidc",
                configuration.getEndpointBase());
        assertEquals(Arrays.asList("dsm", "app2"), configuration.getClientKeys());
        assertEquals("dsm", configuration.getClientId("dsm"));
        assertEquals("custom-app", configuration.getClientId("app2"));
        assertEquals("dsm-secret", configuration.getClientSecret("dsm"));
        assertEquals(new LinkedHashSet<>(Arrays.asList(
                "https://nas.example.com",
                "https://nas.example.com/sso/callback")),
                configuration.getClientRedirectUris("dsm"));
        assertEquals(new LinkedHashSet<>(Arrays.asList("openid", "profile", "email")),
                configuration.getClientScopes("dsm"));
        assertEquals(new LinkedHashSet<>(Arrays.asList("openid", "profile", "email")),
                configuration.getClientScopes("app2"));
        assertFalse(configuration.isClientPkceRequired("dsm"));
        assertTrue(configuration.isClientPkceRequired("app2"));
        assertEquals(300, configuration.getIDTokenValidity());
        assertEquals(300, configuration.getAccessTokenValidity());

    }

    @Test
    public void testIssuerIncludingOidcPath() throws Exception {

        OIDCIdPConfiguration configuration = new OIDCIdPConfiguration(
                new TestEnvironment().set("oidc-idp-issuer",
                        "https://guac.example.com/guacamole/oidc/"));

        assertEquals("https://guac.example.com/guacamole/oidc",
                configuration.getIssuer());
        assertEquals("https://guac.example.com/guacamole/oidc",
                configuration.getEndpointBase());

    }

    @Test
    public void testDisabledByDefault() {
        OIDCIdPConfiguration configuration =
                new OIDCIdPConfiguration(new TestEnvironment());
        assertFalse(configuration.isEnabled());
    }

    @Test
    public void testInvalidIssuerRejected() throws Exception {

        OIDCIdPConfiguration configuration = new OIDCIdPConfiguration(
                new TestEnvironment().set("oidc-idp-issuer", "ftp://guac.example.com"));

        try {
            configuration.getIssuer();
            fail("Expected non-HTTP issuer to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }

    }

    @Test
    public void testClientRegistryLoadsClients() throws Exception {

        OIDCIdPConfiguration configuration =
                new OIDCIdPConfiguration(createEnvironment());
        ClientRegistry registry = new ClientRegistry(configuration);

        Collection<OIDCClient> clients = registry.getClients();
        assertEquals(2, clients.size());

        OIDCClient dsm = registry.getClient("dsm");
        assertNotNull(dsm);
        assertEquals("dsm", dsm.getClientId());
        assertTrue(dsm.verifySecret("dsm-secret"));
        assertFalse(dsm.verifySecret("wrong-secret"));
        assertFalse(dsm.verifySecret(null));
        assertFalse(dsm.verifySecret(""));
        assertTrue(dsm.isRedirectUriAllowed("https://nas.example.com"));
        assertTrue(dsm.isRedirectUriAllowed("https://nas.example.com/sso/callback"));
        assertFalse(dsm.isRedirectUriAllowed("https://nas.example.com/"));
        assertFalse(dsm.isRedirectUriAllowed("https://evil.example.com"));
        assertFalse(dsm.isRedirectUriAllowed(null));
        assertFalse(dsm.isPkceRequired());
        assertTrue(dsm.areScopesAllowed(new LinkedHashSet<>(
                Arrays.asList("openid", "email"))));
        assertFalse(dsm.areScopesAllowed(new LinkedHashSet<>(
                Arrays.asList("openid", "admin"))));

        OIDCClient app2 = registry.getClient("custom-app");
        assertNotNull(app2);
        assertTrue(app2.isPkceRequired());
        assertNull(registry.getClient("app2"));
        assertNull(registry.getClient(null));

    }

    @Test
    public void testMissingSecretRejected() throws Exception {

        TestEnvironment environment = new TestEnvironment()
                .set("oidc-idp-clients", "broken")
                .set("oidc-idp-client.broken.redirect-uris", "https://broken.example.com/cb");

        ClientRegistry registry = new ClientRegistry(
                new OIDCIdPConfiguration(environment));

        try {
            registry.getClient("broken");
            fail("Expected missing client secret to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }

    }

    @Test
    public void testRedirectUriWithFragmentRejected() throws Exception {

        TestEnvironment environment = new TestEnvironment()
                .set("oidc-idp-clients", "broken")
                .set("oidc-idp-client.broken.secret", "secret")
                .set("oidc-idp-client.broken.redirect-uris",
                        "https://broken.example.com/cb#fragment");

        OIDCIdPConfiguration configuration =
                new OIDCIdPConfiguration(environment);

        try {
            configuration.getClientRedirectUris("broken");
            fail("Expected redirect URI with fragment to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }

    }

    @Test
    public void testScopesWithoutOpenIdRejected() throws Exception {

        TestEnvironment environment = new TestEnvironment()
                .set("oidc-idp-client.broken.scopes", "profile email");

        OIDCIdPConfiguration configuration =
                new OIDCIdPConfiguration(environment);

        try {
            configuration.getClientScopes("broken");
            fail("Expected scopes without openid to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }

    }

    @Test
    public void testValidityOverrides() throws Exception {

        OIDCIdPConfiguration configuration = new OIDCIdPConfiguration(
                new TestEnvironment()
                        .set("oidc-idp-id-token-validity", "600")
                        .set("oidc-idp-access-token-validity", "120"));

        assertEquals(600, configuration.getIDTokenValidity());
        assertEquals(120, configuration.getAccessTokenValidity());

        OIDCIdPConfiguration invalid = new OIDCIdPConfiguration(
                new TestEnvironment().set("oidc-idp-id-token-validity", "0"));

        try {
            invalid.getIDTokenValidity();
            fail("Expected non-positive validity to be rejected");
        }
        catch (GuacamoleException e) {
            // Expected
        }

    }

    @Test
    public void testClientWithFixedScopes() {
        Set<String> redirectUris = new LinkedHashSet<>(
                Arrays.asList("https://nas.example.com"));
        Set<String> scopes = new LinkedHashSet<>(
                Arrays.asList("openid", "profile"));
        OIDCClient client = new OIDCClient("dsm", "secret", redirectUris, scopes, false);

        assertTrue(client.areScopesAllowed(new LinkedHashSet<>(
                Arrays.asList("openid"))));
        assertFalse(client.areScopesAllowed(null));
    }

}
