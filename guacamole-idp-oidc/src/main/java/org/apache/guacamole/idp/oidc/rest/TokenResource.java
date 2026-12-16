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

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.inject.Inject;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.Consumes;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.MultivaluedMap;
import javax.ws.rs.core.Response;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.conf.ClientRegistry;
import org.apache.guacamole.idp.oidc.conf.OIDCClient;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.token.AccessTokenService;
import org.apache.guacamole.idp.oidc.token.AuthorizationCode;
import org.apache.guacamole.idp.oidc.token.AuthorizationCodeService;
import org.apache.guacamole.idp.oidc.token.IdTokenService;
import org.apache.guacamole.idp.oidc.token.Pkce;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * OAuth 2.0 token endpoint. Exchanges a single-use authorization code for an
 * RS256-signed ID token and an opaque access token. Supports client
 * authentication using either client_secret_basic or client_secret_post, and
 * PKCE verification with method S256 when a code challenge was provided.
 */
@Path("/token")
public class TokenResource {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(TokenResource.class);

    /**
     * The OIDC IdP configuration service.
     */
    @Inject
    private OIDCIdPConfiguration configuration;

    /**
     * Registry of configured OIDC clients.
     */
    @Inject
    private ClientRegistry clientRegistry;

    /**
     * Service for consuming authorization codes.
     */
    @Inject
    private AuthorizationCodeService authorizationCodeService;

    /**
     * Service for issuing access tokens.
     */
    @Inject
    private AccessTokenService accessTokenService;

    /**
     * Service for issuing signed ID tokens.
     */
    @Inject
    private IdTokenService idTokenService;

    /**
     * Returns the first value of the given form parameter, or null if the
     * parameter is absent.
     *
     * @param form
     *     The submitted form parameters.
     *
     * @param name
     *     The name of the parameter to read.
     *
     * @return
     *     The value of the parameter, or null if absent.
     */
    private static String getFormParameter(MultivaluedMap<String, String> form,
            String name) {
        if (form == null)
            return null;
        return form.getFirst(name);
    }

    /**
     * URL-decodes a Basic authentication component, returning null if the
     * component is not valid form-encoded data.
     *
     * @param value
     *     The component to decode.
     *
     * @return
     *     The decoded component, or null if decoding failed.
     */
    private static String urlDecodeOrNull(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8.name());
        }
        catch (UnsupportedEncodingException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Builds an invalid_client error response.
     *
     * @param usedBasic
     *     Whether the client attempted HTTP Basic authentication, in which
     *     case a WWW-Authenticate challenge is included.
     *
     * @param description
     *     A human-readable description of the error.
     *
     * @return
     *     The HTTP 401 response.
     */
    private Response invalidClient(boolean usedBasic, String description) {
        if (usedBasic)
            return Responses.oauthError(401, "invalid_client", description,
                    "Basic realm=\"Guacamole OIDC\"");
        return Responses.oauthError(401, "invalid_client", description);
    }

    /**
     * Attempts to authenticate a client using decoded HTTP Basic credentials.
     * Both raw (client_id:client_secret) and, per RFC 6749 section 2.3.1,
     * form-url-encoded components are accepted.
     *
     * @param rawClientId
     *     The client ID as decoded from the Basic header.
     *
     * @param rawClientSecret
     *     The client secret as decoded from the Basic header.
     *
     * @return
     *     The authenticated client, or null if authentication failed.
     *
     * @throws GuacamoleException
     *     If the client configuration is invalid.
     */
    private OIDCClient authenticateBasic(String rawClientId,
            String rawClientSecret) throws GuacamoleException {

        // Try the credentials exactly as sent
        OIDCClient client = clientRegistry.getClient(rawClientId);
        if (client != null && client.verifySecret(rawClientSecret))
            return client;

        // Fall back to form-url-decoded credentials as required by RFC 6749
        String decodedClientId = urlDecodeOrNull(rawClientId);
        String decodedClientSecret = urlDecodeOrNull(rawClientSecret);
        if (decodedClientId != null && decodedClientSecret != null
                && (!decodedClientId.equals(rawClientId)
                    || !decodedClientSecret.equals(rawClientSecret))) {
            client = clientRegistry.getClient(decodedClientId);
            if (client != null && client.verifySecret(decodedClientSecret))
                return client;
        }

        return null;

    }

    /**
     * Processes a token request after the IdP enabled check.
     *
     * @param request
     *     The HTTP request, used to read the Authorization header.
     *
     * @param form
     *     The submitted form parameters.
     *
     * @return
     *     The HTTP response.
     *
     * @throws GuacamoleException
     *     If a configuration error prevents the request from being processed.
     */
    private Response processToken(HttpServletRequest request,
            MultivaluedMap<String, String> form) throws GuacamoleException {

        // Authenticate the client using either client_secret_basic or
        // client_secret_post
        String authorization = request.getHeader("Authorization");
        boolean usedBasic = authorization != null
                && authorization.regionMatches(true, 0, "Basic ", 0, 6);

        if (authorization != null && !authorization.trim().isEmpty() && !usedBasic)
            return invalidClient(false, "Unsupported client authentication method.");

        OIDCClient client;
        if (usedBasic) {

            String formSecret = getFormParameter(form, "client_secret");
            if (formSecret != null && !formSecret.isEmpty())
                return Responses.oauthError(400, "invalid_request",
                        "Multiple client authentication methods were used.");

            String encodedCredentials = authorization.substring(6).trim();
            String decodedCredentials;
            try {
                decodedCredentials = new String(
                        Base64.getDecoder().decode(encodedCredentials),
                        StandardCharsets.UTF_8);
            }
            catch (IllegalArgumentException e) {
                return invalidClient(true, "Invalid Basic authorization header.");
            }

            int colon = decodedCredentials.indexOf(':');
            if (colon < 0)
                return invalidClient(true, "Invalid Basic authorization header.");

            String rawClientId = decodedCredentials.substring(0, colon);
            String rawClientSecret = decodedCredentials.substring(colon + 1);

            client = authenticateBasic(rawClientId, rawClientSecret);
            if (client == null)
                return invalidClient(true, "Client authentication failed.");

            String bodyClientId = getFormParameter(form, "client_id");
            if (bodyClientId != null && !bodyClientId.isEmpty()
                    && !bodyClientId.equals(client.getClientId()))
                return Responses.oauthError(400, "invalid_request",
                        "client_id does not match the authenticated client.");

        }
        else {

            String clientId = getFormParameter(form, "client_id");
            String clientSecret = getFormParameter(form, "client_secret");
            if (clientId == null || clientId.isEmpty())
                return invalidClient(false, "Client authentication failed.");

            client = clientRegistry.getClient(clientId);
            if (client == null || !client.verifySecret(clientSecret))
                return invalidClient(false, "Client authentication failed.");

        }

        // Only the authorization code grant is supported
        String grantType = getFormParameter(form, "grant_type");
        if (grantType == null || grantType.isEmpty())
            return Responses.oauthError(400, "invalid_request",
                    "Missing grant_type parameter.");
        if (!"authorization_code".equals(grantType))
            return Responses.oauthError(400, "unsupported_grant_type",
                    "Only grant_type=authorization_code is supported.");

        // Consume the authorization code (at most once, regardless of outcome)
        String code = getFormParameter(form, "code");
        if (code == null || code.isEmpty())
            return Responses.oauthError(400, "invalid_request",
                    "Missing code parameter.");

        AuthorizationCode authorizationCode = authorizationCodeService.consume(code);
        if (authorizationCode == null)
            return Responses.oauthError(400, "invalid_grant",
                    "The authorization code is invalid or has expired.");

        // The code must have been issued to the authenticated client
        if (!client.getClientId().equals(authorizationCode.getClientId()))
            return Responses.oauthError(400, "invalid_grant",
                    "The authorization code was not issued to this client.");

        // The redirect URI must match the authorization request exactly
        String redirectUri = getFormParameter(form, "redirect_uri");
        if (redirectUri == null || redirectUri.isEmpty())
            return Responses.oauthError(400, "invalid_request",
                    "Missing redirect_uri parameter.");
        if (!redirectUri.equals(authorizationCode.getRedirectUri()))
            return Responses.oauthError(400, "invalid_grant",
                    "The redirect_uri does not match the authorization request.");

        // Verify PKCE when a code challenge was provided at authorization
        if (authorizationCode.getCodeChallenge() != null) {
            String codeVerifier = getFormParameter(form, "code_verifier");
            if (codeVerifier == null || codeVerifier.isEmpty())
                return Responses.oauthError(400, "invalid_grant",
                        "Missing code_verifier parameter.");
            if (!Pkce.verifyS256(codeVerifier, authorizationCode.getCodeChallenge()))
                return Responses.oauthError(400, "invalid_grant",
                        "The code_verifier does not match the code_challenge.");
        }

        // Issue tokens
        OIDCIdentity identity = authorizationCode.getIdentity();
        String accessToken = accessTokenService.issue(client.getClientId(),
                identity, authorizationCode.getScopes());
        String idToken = idTokenService.createIdToken(client, identity,
                authorizationCode.getNonce());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("access_token", accessToken);
        result.put("token_type", "Bearer");
        result.put("expires_in", configuration.getAccessTokenValidity());
        result.put("id_token", idToken);
        result.put("scope", String.join(" ", authorizationCode.getScopes()));

        logger.debug("Issued tokens for client \"{}\" and user \"{}\".",
                client.getClientId(), identity.getUsername());

        return Responses.jsonNoStore(200, result);

    }

    /**
     * Handles an OAuth 2.0 token request.
     *
     * @param request
     *     The HTTP request, used to read the Authorization header.
     *
     * @param form
     *     The submitted form parameters.
     *
     * @return
     *     The HTTP response containing the token response or OAuth 2.0 error.
     */
    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    public Response token(@Context HttpServletRequest request,
            MultivaluedMap<String, String> form) {

        if (!configuration.isEnabled())
            return Response.status(Response.Status.NOT_FOUND).build();

        try {
            return processToken(request, form);
        }
        catch (GuacamoleException e) {
            logger.error("Unable to process OIDC token request: {}",
                    e.getMessage());
            logger.debug("OIDC IdP token request error.", e);
            return Responses.oauthError(500, "server_error",
                    "The OIDC Identity Provider is not correctly configured.");
        }

    }

}
