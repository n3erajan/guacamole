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

package org.apache.guacamole.idp.oidc.rest;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.inject.Inject;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * OIDC Discovery endpoint, serving the OpenID Provider Metadata document at
 * "/oidc/.well-known/openid-configuration".
 */
@Path("/.well-known/openid-configuration")
public class DiscoveryResource {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(DiscoveryResource.class);

    /**
     * The OIDC IdP configuration service.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * Returns the OpenID Provider Metadata document describing the Guacamole
     * OIDC Identity Provider.
     *
     * @return
     *     An HTTP 200 response containing the discovery document, an HTTP 404
     *     response if the IdP is disabled, or an HTTP 500 response if the IdP
     *     configuration is invalid.
     */
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getConfiguration() {

        if (!configuration.isEnabled())
            return Response.status(Response.Status.NOT_FOUND).build();

        try {

            String issuer = configuration.getIssuer();
            String endpointBase = configuration.getEndpointBase();

            Map<String, Object> document = new LinkedHashMap<>();
            document.put("issuer", issuer);
            document.put("authorization_endpoint", endpointBase + "/authorize");
            document.put("token_endpoint", endpointBase + "/token");
            document.put("userinfo_endpoint", endpointBase + "/userinfo");
            document.put("jwks_uri", endpointBase + "/jwks");

            document.put("response_types_supported", Arrays.asList("code"));
            document.put("response_modes_supported", Arrays.asList("query"));
            document.put("grant_types_supported", Arrays.asList("authorization_code"));
            document.put("subject_types_supported", Arrays.asList("public"));
            document.put("id_token_signing_alg_values_supported", Arrays.asList("RS256"));
            document.put("scopes_supported", Arrays.asList("openid", "profile", "email"));
            document.put("token_endpoint_auth_methods_supported",
                    Arrays.asList("client_secret_basic", "client_secret_post"));
            document.put("code_challenge_methods_supported", Arrays.asList("S256"));
            document.put("claims_supported", Arrays.asList(
                    "iss", "sub", "aud", "exp", "iat", "jti", "nonce",
                    "preferred_username", "username", "name", "email"));

            return Responses.json(200, document);

        }
        catch (GuacamoleException e) {
            logger.error("Unable to serve OIDC discovery document: {}",
                    e.getMessage());
            logger.debug("OIDC IdP configuration error.", e);
            return Responses.json(500, Responses.errorMap("server_error",
                    "The OIDC Identity Provider is not correctly configured."));
        }

    }

}
