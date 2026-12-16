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

import javax.inject.Inject;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.sign.SigningKeyService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * JWKS endpoint, publishing the public RSA key used to verify RS256-signed ID
 * tokens.
 */
@Path("/jwks")
public class JwksResource {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(JwksResource.class);

    /**
     * The OIDC IdP configuration service.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * Service providing the signing key whose public portion is published.
     */
    @Inject
    private SigningKeyService signingKeyService;

    /**
     * Returns the JSON Web Key Set containing the public signing key.
     *
     * @return
     *     An HTTP 200 response containing the JWKS document, an HTTP 404
     *     response if the IdP is disabled, or an HTTP 500 response if the
     *     signing key cannot be loaded.
     */
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getJwks() {

        if (!configuration.isEnabled())
            return Response.status(Response.Status.NOT_FOUND).build();

        try {
            return Response.status(Response.Status.OK)
                    .type(MediaType.APPLICATION_JSON)
                    .header("Cache-Control", "public, max-age=300")
                    .entity(signingKeyService.getJwks())
                    .build();
        }
        catch (GuacamoleException e) {
            logger.error("Unable to serve OIDC JWKS: {}", e.getMessage());
            logger.debug("OIDC IdP signing key error.", e);
            return Responses.json(500, Responses.errorMap("server_error",
                    "The OIDC Identity Provider is not correctly configured."));
        }

    }

}
