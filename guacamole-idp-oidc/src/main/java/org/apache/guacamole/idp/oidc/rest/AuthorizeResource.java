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
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import javax.inject.Inject;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.idp.oidc.auth.AuthCookie;
import org.apache.guacamole.idp.oidc.conf.ClientRegistry;
import org.apache.guacamole.idp.oidc.conf.OIDCClient;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.session.OIDCIdentity;
import org.apache.guacamole.idp.oidc.session.OIDCSessionResolver;
import org.apache.guacamole.idp.oidc.token.AuthorizationCodeService;
import org.apache.guacamole.idp.oidc.token.Pkce;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * OAuth 2.0 / OIDC authorization endpoint. Reuses the authenticated Guacamole
 * web session (via the auth cookie set at login, or a "token" query parameter
 * as fallback) and, if authenticated, immediately issues an authorization code
 * without any consent screen. If unauthenticated, the browser is redirected
 * to the Guacamole login page, which resumes the authorization request after
 * successful login.
 */
@Path("/authorize")
public class AuthorizeResource {

    /**
     * Logger for this class.
     */
    private static final Logger logger = LoggerFactory.getLogger(AuthorizeResource.class);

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
     * Service for issuing authorization codes.
     */
    @Inject
    private AuthorizationCodeService authorizationCodeService;

    /**
     * Resolver for the current Guacamole user session.
     */
    @Inject
    private OIDCSessionResolver sessionResolver;

    /**
     * Builds a redirect response to the given client redirect URI containing
     * an OAuth 2.0 error response.
     *
     * @param redirectUri
     *     The validated redirect URI of the client.
     *
     * @param state
     *     The state value from the authorization request, if any.
     *
     * @param error
     *     The OAuth 2.0 error code.
     *
     * @param description
     *     A human-readable description of the error.
     *
     * @return
     *     The HTTP 302 redirect response.
     */
    private Response redirectError(String redirectUri, String state,
            String error, String description) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("error", error);
        parameters.put("error_description", description);
        parameters.put("state", state);
        return Responses.redirect(
                Responses.appendQueryParameters(redirectUri, parameters));
    }

    /**
     * Resolves the currently-authenticated Guacamole user from the auth cookie
     * or, as a fallback, the "token" query parameter.
     *
     * @param request
     *     The authorization request.
     *
     * @return
     *     The identity of the authenticated user, or null if no valid
     *     Guacamole session is present.
     *
     * @throws GuacamoleException
     *     If an unexpected error occurs while resolving the session.
     */
    private OIDCIdentity resolveUser(HttpServletRequest request)
            throws GuacamoleException {

        String cookieToken = AuthCookie.get(request);
        OIDCIdentity identity = sessionResolver.resolveSession(cookieToken);
        if (identity != null)
            return identity;

        // Fall back to a token query parameter for non-browser clients
        String queryToken = request.getParameter("token");
        if (queryToken != null && !queryToken.isEmpty()
                && !queryToken.equals(cookieToken))
            return sessionResolver.resolveSession(queryToken);

        return null;

    }

    /**
     * Handles an OIDC authorization request.
     *
     * @param request
     *     The HTTP request, used to read the auth cookie and raw query string.
     *
     * @param responseType
     *     The requested OAuth 2.0 response type. Only "code" is supported.
     *
     * @param clientId
     *     The ID of the client requesting authorization.
     *
     * @param redirectUri
     *     The redirect URI to which the authorization response is sent. Must
     *     exactly match a URI registered for the client.
     *
     * @param scope
     *     The space-separated requested scopes. Must include "openid" and be
     *     allowed for the client.
     *
     * @param state
     *     The opaque state value to echo back to the client. Required.
     *
     * @param nonce
     *     An optional nonce to include in the ID token.
     *
     * @param codeChallenge
     *     An optional PKCE S256 code challenge.
     *
     * @param codeChallengeMethod
     *     The PKCE code challenge method, which must be "S256" if a challenge
     *     is provided.
     *
     * @return
     *     The HTTP response: either a redirect to the client redirect URI
     *     containing an authorization code or error, a redirect to the
     *     Guacamole login page, or an HTML error response.
     */
    @GET
    @Produces(MediaType.TEXT_HTML)
    public Response authorize(
            @Context HttpServletRequest request,
            @QueryParam("response_type") String responseType,
            @QueryParam("client_id") String clientId,
            @QueryParam("redirect_uri") String redirectUri,
            @QueryParam("scope") String scope,
            @QueryParam("state") String state,
            @QueryParam("nonce") String nonce,
            @QueryParam("code_challenge") String codeChallenge,
            @QueryParam("code_challenge_method") String codeChallengeMethod) {

        if (!configuration.isEnabled())
            return Response.status(Response.Status.NOT_FOUND).build();

        OIDCClient client;
        try {
            client = clientRegistry.getClient(clientId);
        }
        catch (GuacamoleException e) {
            logger.error("Unable to load OIDC client configuration: {}",
                    e.getMessage());
            logger.debug("OIDC IdP client configuration error.", e);
            return Responses.htmlError(500,
                    "The OIDC Identity Provider is not correctly configured.");
        }

        // Client ID and redirect URI cannot be trusted until validated; never
        // redirect to an unvalidated URI
        if (client == null)
            return Responses.htmlError(400, "Invalid client_id.");

        if (!client.isRedirectUriAllowed(redirectUri))
            return Responses.htmlError(400, "Invalid redirect_uri.");

        // Validate response_type
        if (responseType == null || responseType.isEmpty())
            return redirectError(redirectUri, state, "invalid_request",
                    "Missing response_type parameter.");
        if (!"code".equals(responseType))
            return redirectError(redirectUri, state, "unsupported_response_type",
                    "Only response_type=code is supported.");

        // Validate state
        if (state == null || state.isEmpty())
            return redirectError(redirectUri, state, "invalid_request",
                    "Missing state parameter.");

        // Validate scopes
        if (scope == null || scope.trim().isEmpty())
            return redirectError(redirectUri, state, "invalid_scope",
                    "Missing scope parameter.");

        Set<String> requestedScopes = new LinkedHashSet<>();
        for (String requestedScope : scope.trim().split("\\s+")) {
            if (!requestedScope.isEmpty())
                requestedScopes.add(requestedScope);
        }

        if (!requestedScopes.contains("openid"))
            return redirectError(redirectUri, state, "invalid_scope",
                    "The openid scope is required.");
        if (!client.areScopesAllowed(requestedScopes))
            return redirectError(redirectUri, state, "invalid_scope",
                    "One or more requested scopes are not allowed for this client.");

        // Validate PKCE (S256 only)
        boolean hasChallenge = codeChallenge != null && !codeChallenge.isEmpty();
        boolean hasMethod = codeChallengeMethod != null && !codeChallengeMethod.isEmpty();

        if (hasChallenge) {
            if (!Pkce.METHOD_S256.equals(codeChallengeMethod))
                return redirectError(redirectUri, state, "invalid_request",
                        "code_challenge_method must be S256.");
            if (!Pkce.isValidS256Challenge(codeChallenge))
                return redirectError(redirectUri, state, "invalid_request",
                        "Invalid code_challenge.");
        }
        else {
            if (hasMethod)
                return redirectError(redirectUri, state, "invalid_request",
                        "code_challenge is required when code_challenge_method is provided.");
            if (client.isPkceRequired())
                return redirectError(redirectUri, state, "invalid_request",
                        "code_challenge is required for this client.");
        }

        OIDCIdentity identity;
        try {
            identity = resolveUser(request);
        }
        catch (GuacamoleException e) {
            logger.error("Unable to resolve Guacamole session for OIDC "
                    + "authorization request: {}", e.getMessage());
            logger.debug("Guacamole session resolution error.", e);
            return Responses.htmlError(500,
                    "Unable to determine the current Guacamole session.");
        }

        // If not authenticated, send the browser to the Guacamole login page,
        // carrying the original authorize URL so the frontend can resume it
        if (identity == null) {

            String contextPath = request.getContextPath();
            String queryString = request.getQueryString();
            String relativeAuthorize = contextPath + "/oidc/authorize"
                    + (queryString != null && !queryString.isEmpty()
                            ? "?" + queryString : "");

            String loginUrl = contextPath + "/?oidc_authorize="
                    + Responses.urlEncode(relativeAuthorize);

            return Responses.redirect(loginUrl);

        }

        // Immediately approve the request (no consent screen for registered
        // clients) and issue a single-use authorization code
        String normalizedNonce = nonce != null && !nonce.isEmpty() ? nonce : null;
        String normalizedChallenge = hasChallenge ? codeChallenge : null;
        String normalizedMethod = hasChallenge ? codeChallengeMethod : null;

        String code = authorizationCodeService.create(
                client.getClientId(), redirectUri, identity, requestedScopes,
                normalizedNonce, normalizedChallenge, normalizedMethod);

        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("code", code);
        parameters.put("state", state);

        logger.debug("Issued authorization code for client \"{}\" and user \"{}\".",
                client.getClientId(), identity.getUsername());

        return Responses.redirect(
                Responses.appendQueryParameters(redirectUri, parameters));

    }

}
