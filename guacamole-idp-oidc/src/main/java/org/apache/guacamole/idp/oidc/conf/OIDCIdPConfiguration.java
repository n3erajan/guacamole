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

package org.apache.guacamole.idp.oidc.conf;

import com.google.inject.Inject;
import java.io.File;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.environment.Environment;
import org.apache.guacamole.properties.BooleanGuacamoleProperty;
import org.apache.guacamole.properties.FileGuacamoleProperty;
import org.apache.guacamole.properties.IntegerGuacamoleProperty;
import org.apache.guacamole.properties.StringGuacamoleProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Service which reads and validates configuration for the Guacamole OIDC
 * Identity Provider from the Guacamole environment.
 */
public class OIDCIdPConfiguration {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(OIDCIdPConfiguration.class);

    /**
     * The default space-separated scopes allowed for a client if none are
     * configured.
     */
    public static final String DEFAULT_SCOPES = "openid profile email";

    /**
     * The default lifetime of issued ID tokens, in seconds.
     */
    public static final int DEFAULT_ID_TOKEN_VALIDITY = 300;

    /**
     * The default lifetime of issued access tokens, in seconds.
     */
    public static final int DEFAULT_ACCESS_TOKEN_VALIDITY = 300;

    /**
     * Whether the OIDC Identity Provider is enabled.
     */
    private static final BooleanGuacamoleProperty OIDC_IDP_ENABLED =
            new BooleanGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-enabled"; }

    };

    /**
     * The public base URL of the Guacamole web application, used as the OIDC
     * issuer (for example "https://guac.example.com/guacamole").
     */
    private static final StringGuacamoleProperty OIDC_IDP_ISSUER =
            new StringGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-issuer"; }

    };

    /**
     * The path to the unencrypted RSA private key (PKCS#8 or PKCS#1 PEM) used
     * to sign ID tokens.
     */
    private static final FileGuacamoleProperty OIDC_IDP_SIGNING_KEY =
            new FileGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-signing-key"; }

    };

    /**
     * The key ID ("kid") to publish for the signing key. If omitted, a key ID
     * is derived from the public key.
     */
    private static final StringGuacamoleProperty OIDC_IDP_SIGNING_KEY_ID =
            new StringGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-signing-key-id"; }

    };

    /**
     * Comma-separated list of configured OIDC client keys. Each key has
     * associated properties named "oidc-idp-client.&lt;key&gt;.*".
     */
    private static final StringGuacamoleProperty OIDC_IDP_CLIENTS =
            new StringGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-clients"; }

    };

    /**
     * The lifetime of issued ID tokens, in seconds.
     */
    private static final IntegerGuacamoleProperty OIDC_IDP_ID_TOKEN_VALIDITY =
            new IntegerGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-id-token-validity"; }

    };

    /**
     * The lifetime of issued access tokens, in seconds.
     */
    private static final IntegerGuacamoleProperty OIDC_IDP_ACCESS_TOKEN_VALIDITY =
            new IntegerGuacamoleProperty() {

        @Override
        public String getName() { return "oidc-idp-access-token-validity"; }

    };

    /**
     * The Guacamole server environment.
     */
    @Inject
    private Environment environment;

    /**
     * Creates a new configuration service using the Guacamole environment.
     */
    public OIDCIdPConfiguration() {
    }

    /**
     * Creates a new configuration service backed by the given environment.
     * Intended for tests.
     *
     * @param environment
     *     The environment to read configuration from.
     */
    public OIDCIdPConfiguration(Environment environment) {
        this.environment = environment;
    }

    /**
     * Returns whether the OIDC Identity Provider is enabled. If the relevant
     * property cannot be parsed, an error is logged and the IdP is treated as
     * disabled.
     *
     * @return
     *     true if the OIDC Identity Provider is enabled, false otherwise.
     */
    public boolean isEnabled() {
        try {
            return environment.getProperty(OIDC_IDP_ENABLED, false);
        }
        catch (GuacamoleException e) {
            logger.error("Unable to read \"{}\" from guacamole.properties: {}",
                    OIDC_IDP_ENABLED.getName(), e.getMessage());
            logger.debug("Error reading OIDC IdP enabled property.", e);
            return false;
        }
    }

    /**
     * Returns the configured issuer URL, normalized by removing any trailing
     * slashes.
     *
     * @return
     *     The normalized issuer URL.
     *
     * @throws GuacamoleException
     *     If the issuer property is missing or is not a valid absolute
     *     http:// or https:// URL.
     */
    public String getIssuer() throws GuacamoleException {

        String issuer = environment.getRequiredProperty(OIDC_IDP_ISSUER).trim();
        while (issuer.endsWith("/"))
            issuer = issuer.substring(0, issuer.length() - 1);

        if (issuer.isEmpty())
            throw new GuacamoleException("The \"oidc-idp-issuer\" property must not be empty.");

        URI uri;
        try {
            uri = new URI(issuer);
        }
        catch (URISyntaxException e) {
            throw new GuacamoleException("The \"oidc-idp-issuer\" property is not a valid URL: "
                    + e.getMessage(), e);
        }

        String scheme = uri.getScheme();
        if (uri.getHost() == null || scheme == null
                || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)))
            throw new GuacamoleException("The \"oidc-idp-issuer\" property must be an "
                    + "absolute http:// or https:// URL (for example "
                    + "\"https://guac.example.com/guacamole\").");

        return issuer;

    }

    /**
     * Returns the base URL of all OIDC endpoints served by Guacamole. If the
     * configured issuer is the web application base URL (for example
     * "https://guac.example.com/guacamole"), this is the issuer with "/oidc"
     * appended. If the configured issuer already ends with "/oidc" (for
     * example "https://guac.example.com/guacamole/oidc"), it is used directly,
     * which makes the issuer conform to the standard discovery URL layout
     * "&lt;issuer&gt;/.well-known/openid-configuration".
     *
     * @return
     *     The base URL of all OIDC endpoints.
     *
     * @throws GuacamoleException
     *     If the issuer cannot be read or is invalid.
     */
    public String getEndpointBase() throws GuacamoleException {
        String issuer = getIssuer();
        if (issuer.endsWith("/oidc"))
            return issuer;
        return issuer + "/oidc";
    }

    /**
     * Returns the file containing the RSA private key used to sign ID tokens.
     *
     * @return
     *     The configured RSA private key file.
     *
     * @throws GuacamoleException
     *     If the signing key property is missing.
     */
    public File getSigningKeyFile() throws GuacamoleException {
        return environment.getRequiredProperty(OIDC_IDP_SIGNING_KEY);
    }

    /**
     * Returns the configured signing key ID ("kid"), or null if none was
     * configured and a key ID should be derived from the key itself.
     *
     * @return
     *     The configured key ID, or null if not configured.
     *
     * @throws GuacamoleException
     *     If the signing key ID property cannot be parsed.
     */
    public String getSigningKeyId() throws GuacamoleException {
        String keyId = environment.getProperty(OIDC_IDP_SIGNING_KEY_ID);
        if (keyId == null || keyId.trim().isEmpty())
            return null;
        return keyId.trim();
    }

    /**
     * Returns the configured client keys, as listed by the comma-separated
     * "oidc-idp-clients" property. Blank and duplicate entries are ignored.
     *
     * @return
     *     The list of configured client keys, in the order defined.
     *
     * @throws GuacamoleException
     *     If the clients property cannot be parsed.
     */
    public List<String> getClientKeys() throws GuacamoleException {
        Collection<String> rawKeys = environment.getPropertyCollection(
                OIDC_IDP_CLIENTS, Collections.<String>emptyList());
        List<String> keys = new ArrayList<>();
        if (rawKeys != null) {
            Set<String> seen = new LinkedHashSet<>();
            for (String rawKey : rawKeys) {
                if (rawKey == null)
                    continue;
                String key = rawKey.trim();
                if (!key.isEmpty() && seen.add(key))
                    keys.add(key);
            }
        }
        return keys;
    }

    /**
     * Returns the value of an arbitrary optional string property.
     *
     * @param name
     *     The name of the property to read.
     *
     * @return
     *     The value of the property, or null if not set.
     *
     * @throws GuacamoleException
     *     If the property cannot be parsed.
     */
    private String getString(String name) throws GuacamoleException {
        return environment.getProperty(new StringGuacamoleProperty() {

            @Override
            public String getName() { return name; }

        });
    }

    /**
     * Returns the values of an arbitrary optional list property, split on
     * commas or semicolons.
     *
     * @param name
     *     The name of the property to read.
     *
     * @return
     *     The configured values, or null if the property is not set.
     *
     * @throws GuacamoleException
     *     If the property cannot be parsed.
     */
    private Collection<String> getStringCollection(String name) throws GuacamoleException {
        return environment.getPropertyCollection(new StringGuacamoleProperty() {

            @Override
            public String getName() { return name; }

        });
    }

    /**
     * Returns the full property name for a property of the client with the
     * given configuration key.
     *
     * @param key
     *     The configuration key of the client (an entry in "oidc-idp-clients").
     *
     * @param suffix
     *     The suffix of the client property (for example "secret").
     *
     * @return
     *     The full property name.
     */
    private static String clientPropertyName(String key, String suffix) {
        return "oidc-idp-client." + key + "." + suffix;
    }

    /**
     * Returns the OAuth client ID of the client with the given configuration
     * key. If no explicit client ID is configured, the configuration key is
     * used as the client ID.
     *
     * @param key
     *     The configuration key of the client.
     *
     * @return
     *     The client ID of the client.
     *
     * @throws GuacamoleException
     *     If the client ID property cannot be parsed.
     */
    public String getClientId(String key) throws GuacamoleException {
        String clientId = getString(clientPropertyName(key, "id"));
        if (clientId == null || clientId.trim().isEmpty())
            return key;
        return clientId.trim();
    }

    /**
     * Returns the client secret of the client with the given configuration
     * key. The secret is required.
     *
     * @param key
     *     The configuration key of the client.
     *
     * @return
     *     The client secret of the client.
     *
     * @throws GuacamoleException
     *     If the secret property is missing or empty.
     */
    public String getClientSecret(String key) throws GuacamoleException {
        String propertyName = clientPropertyName(key, "secret");
        String secret = getString(propertyName);
        if (secret == null || secret.isEmpty())
            throw new GuacamoleException("OIDC IdP client \"" + key
                    + "\" is missing required property \"" + propertyName + "\".");
        return secret;
    }

    /**
     * Returns the set of allowed redirect URIs of the client with the given
     * configuration key. The URIs are read from the comma-separated
     * "oidc-idp-client.&lt;key&gt;.redirect-uris" property. At least one
     * redirect URI is required, and each must be an absolute URI without a
     * fragment component.
     *
     * @param key
     *     The configuration key of the client.
     *
     * @return
     *     The set of allowed redirect URIs.
     *
     * @throws GuacamoleException
     *     If the redirect URIs property is missing, empty, or contains an
     *     invalid URI.
     */
    public Set<String> getClientRedirectUris(String key) throws GuacamoleException {

        String propertyName = clientPropertyName(key, "redirect-uris");
        Collection<String> rawUris = getStringCollection(propertyName);

        Set<String> redirectUris = new LinkedHashSet<>();
        if (rawUris != null) {
            for (String rawUri : rawUris) {
                if (rawUri == null)
                    continue;
                String redirectUri = rawUri.trim();
                if (redirectUri.isEmpty())
                    continue;

                URI uri;
                try {
                    uri = new URI(redirectUri);
                }
                catch (URISyntaxException e) {
                    throw new GuacamoleException("OIDC IdP client \"" + key
                            + "\" has invalid redirect URI in \"" + propertyName
                            + "\": " + e.getMessage(), e);
                }

                if (!uri.isAbsolute() || uri.getRawFragment() != null)
                    throw new GuacamoleException("OIDC IdP client \"" + key
                            + "\" redirect URI \"" + redirectUri + "\" in \""
                            + propertyName + "\" must be an absolute URI "
                            + "without a fragment component.");

                redirectUris.add(redirectUri);
            }
        }

        if (redirectUris.isEmpty())
            throw new GuacamoleException("OIDC IdP client \"" + key
                    + "\" is missing required property \"" + propertyName + "\".");

        return redirectUris;

    }

    /**
     * Returns the set of scopes allowed for the client with the given
     * configuration key. Scopes are read from the space-separated
     * "oidc-idp-client.&lt;key&gt;.scopes" property and default to
     * "openid profile email". The resulting set always contains "openid".
     *
     * @param key
     *     The configuration key of the client.
     *
     * @return
     *     The set of allowed scopes for the client.
     *
     * @throws GuacamoleException
     *     If the configured scopes do not include "openid".
     */
    public Set<String> getClientScopes(String key) throws GuacamoleException {

        String scopesValue = getString(clientPropertyName(key, "scopes"));
        if (scopesValue == null || scopesValue.trim().isEmpty())
            scopesValue = DEFAULT_SCOPES;

        Set<String> scopes = new LinkedHashSet<>();
        for (String scope : scopesValue.trim().split("\\s+")) {
            if (!scope.isEmpty())
                scopes.add(scope);
        }

        if (!scopes.contains("openid"))
            throw new GuacamoleException("OIDC IdP client \"" + key
                    + "\" must include the \"openid\" scope in \"" 
                    + clientPropertyName(key, "scopes") + "\".");

        return scopes;

    }

    /**
     * Returns whether the client with the given configuration key requires
     * PKCE (code_challenge/code_verifier with method S256) for authorization
     * code requests. Defaults to false.
     *
     * @param key
     *     The configuration key of the client.
     *
     * @return
     *     true if PKCE is required for the client, false otherwise.
     *
     * @throws GuacamoleException
     *     If the require-pkce property cannot be parsed.
     */
    public boolean isClientPkceRequired(String key) throws GuacamoleException {
        final String propertyName = clientPropertyName(key, "require-pkce");
        return environment.getProperty(new BooleanGuacamoleProperty() {

            @Override
            public String getName() { return propertyName; }

        }, false);
    }

    /**
     * Returns the lifetime of issued ID tokens, in seconds.
     *
     * @return
     *     The ID token validity period, in seconds.
     *
     * @throws GuacamoleException
     *     If the configured validity period is not positive.
     */
    public int getIDTokenValidity() throws GuacamoleException {
        int validity = environment.getProperty(OIDC_IDP_ID_TOKEN_VALIDITY,
                DEFAULT_ID_TOKEN_VALIDITY);
        if (validity <= 0)
            throw new GuacamoleException("The \"oidc-idp-id-token-validity\" "
                    + "property must be a positive number of seconds.");
        return validity;
    }

    /**
     * Returns the lifetime of issued access tokens, in seconds.
     *
     * @return
     *     The access token validity period, in seconds.
     *
     * @throws GuacamoleException
     *     If the configured validity period is not positive.
     */
    public int getAccessTokenValidity() throws GuacamoleException {
        int validity = environment.getProperty(OIDC_IDP_ACCESS_TOKEN_VALIDITY,
                DEFAULT_ACCESS_TOKEN_VALIDITY);
        if (validity <= 0)
            throw new GuacamoleException("The \"oidc-idp-access-token-validity\" "
                    + "property must be a positive number of seconds.");
        return validity;
    }

}
