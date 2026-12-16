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

import java.util.LinkedHashMap;
import java.util.Map;
import javax.inject.Inject;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.token.AccessToken;
import org.apache.guacamole.idp.oidc.token.AccessTokenService;

/**
 * OpenID Connect UserInfo endpoint, returning identity claims for requests
 * authenticated with a valid Bearer access token.
 */
@Path("/userinfo")
public class UserInfoResource {

    /**
     * The OIDC IdP configuration service.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * Service for validating access tokens.
     */
    @Inject
    private AccessTokenService accessTokenService;

    /**
     * Returns the UserInfo claims for the user associated with the Bearer
     * access token in the Authorization header.
     *
     * @param request
     *     The HTTP request.
     *
     * @return
     *     An HTTP 200 response containing the user's claims, or an HTTP 401
     *     response if the access token is missing, invalid, or expired.
     */
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getUserInfo(@Context HttpServletRequest request) {

        if (!configuration.isEnabled())
            return Response.status(Response.Status.NOT_FOUND).build();

        String authorization = request.getHeader("Authorization");
        String token = null;
        if (authorization != null
                && authorization.regionMatches(true, 0, "Bearer ", 0, 7))
            token = authorization.substring(7).trim();

        if (token == null || token.isEmpty())
            return Responses.bearerError("Missing bearer access token.");

        AccessToken accessToken = accessTokenService.validate(token);
        if (accessToken == null)
            return Responses.bearerError("The access token is invalid or has expired.");

        OIDCIdentity identity = accessToken.getIdentity();

        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", identity.getSubject());
        claims.put("preferred_username", identity.getUsername());
        claims.put("username", identity.getUsername());
        if (identity.getName() != null)
            claims.put("name", identity.getName());
        if (identity.getEmail() != null)
            claims.put("email", identity.getEmail());

        return Responses.jsonNoStore(200, claims);

    }

}
