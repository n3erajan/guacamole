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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.ws.rs.core.CacheControl;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;

/**
 * Utility methods for constructing consistent OIDC IdP HTTP responses.
 */
public final class Responses {

    /**
     * This utility class is not intended to be instantiated.
     */
    private Responses() {
    }

    /**
     * Returns a CacheControl instance which disables all caching.
     *
     * @return
     *     A CacheControl instance representing "no-store".
     */
    private static CacheControl noStoreCacheControl() {
        CacheControl cacheControl = new CacheControl();
        cacheControl.setNoStore(true);
        cacheControl.setNoCache(true);
        cacheControl.setMustRevalidate(true);
        return cacheControl;
    }

    /**
     * Builds an OAuth 2.0 error response body.
     *
     * @param error
     *     The OAuth 2.0 error code.
     *
     * @param description
     *     A human-readable description of the error, may be null.
     *
     * @return
     *     A map suitable for JSON serialization.
     */
    public static Map<String, Object> errorMap(String error, String description) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        if (description != null)
            body.put("error_description", description);
        return body;
    }

    /**
     * Builds a JSON response with the given status and entity.
     *
     * @param status
     *     The HTTP status code.
     *
     * @param entity
     *     The entity to serialize as JSON.
     *
     * @return
     *     The HTTP response.
     */
    public static Response json(int status, Object entity) {
        return Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(entity)
                .build();
    }

    /**
     * Builds a non-cacheable JSON response with the given status and entity.
     *
     * @param status
     *     The HTTP status code.
     *
     * @param entity
     *     The entity to serialize as JSON.
     *
     * @return
     *     The HTTP response.
     */
    public static Response jsonNoStore(int status, Object entity) {
        return Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .cacheControl(noStoreCacheControl())
                .header("Pragma", "no-cache")
                .entity(entity)
                .build();
    }

    /**
     * Builds an OAuth 2.0 error JSON response with no-store caching headers.
     *
     * @param status
     *     The HTTP status code.
     *
     * @param error
     *     The OAuth 2.0 error code.
     *
     * @param description
     *     A human-readable description of the error.
     *
     * @return
     *     The HTTP response.
     */
    public static Response oauthError(int status, String error, String description) {
        return jsonNoStore(status, errorMap(error, description));
    }

    /**
     * Builds an OAuth 2.0 error JSON response which includes a
     * WWW-Authenticate header.
     *
     * @param status
     *     The HTTP status code.
     *
     * @param error
     *     The OAuth 2.0 error code.
     *
     * @param description
     *     A human-readable description of the error.
     *
     * @param wwwAuthenticate
     *     The value of the WWW-Authenticate header to include.
     *
     * @return
     *     The HTTP response.
     */
    public static Response oauthError(int status, String error,
            String description, String wwwAuthenticate) {
        Response.ResponseBuilder builder = Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .cacheControl(noStoreCacheControl())
                .header("Pragma", "no-cache")
                .entity(errorMap(error, description));
        if (wwwAuthenticate != null)
            builder.header("WWW-Authenticate", wwwAuthenticate);
        return builder.build();
    }

    /**
     * Builds an HTTP 401 response for an invalid Bearer token, including the
     * appropriate WWW-Authenticate challenge and JSON error body.
     *
     * @param description
     *     A human-readable description of the error.
     *
     * @return
     *     The HTTP response.
     */
    public static Response bearerError(String description) {
        String challenge = "Bearer error=\"invalid_token\"";
        if (description != null)
            challenge += ", error_description=\"" + escapeQuoted(description) + "\"";
        return oauthError(401, "invalid_token", description, challenge);
    }

    /**
     * Builds a simple HTML error response.
     *
     * @param status
     *     The HTTP status code.
     *
     * @param message
     *     The human-readable error message. This will be HTML-escaped.
     *
     * @return
     *     The HTTP response.
     */
    public static Response htmlError(int status, String message) {
        String html = "<!DOCTYPE html>\n"
                + "<html>\n"
                + "<head><meta charset=\"UTF-8\"><title>Guacamole OIDC Identity Provider</title></head>\n"
                + "<body>\n"
                + "<h1>OIDC Identity Provider Error</h1>\n"
                + "<p>" + htmlEscape(message) + "</p>\n"
                + "</body>\n"
                + "</html>\n";
        return Response.status(status)
                .type(MediaType.TEXT_HTML)
                .cacheControl(noStoreCacheControl())
                .header("Pragma", "no-cache")
                .entity(html)
                .build();
    }

    /**
     * Builds an HTTP 302 redirect response with no-store caching headers.
     *
     * @param location
     *     The value of the Location header.
     *
     * @return
     *     The HTTP response.
     */
    public static Response redirect(String location) {
        return Response.status(Response.Status.FOUND)
                .header("Location", location)
                .cacheControl(noStoreCacheControl())
                .header("Pragma", "no-cache")
                .build();
    }

    /**
     * URL-encodes the given value as UTF-8.
     *
     * @param value
     *     The value to encode.
     *
     * @return
     *     The URL-encoded value.
     */
    public static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8.name());
        }
        catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 encoding is not available.", e);
        }
    }

    /**
     * Appends the given query parameters to the given URI, preserving any
     * existing query parameters. Parameters with null values are omitted.
     *
     * @param uri
     *     The URI to append parameters to.
     *
     * @param parameters
     *     The query parameters to append, in order.
     *
     * @return
     *     The URI with the given query parameters appended.
     */
    public static String appendQueryParameters(String uri,
            Map<String, String> parameters) {

        if (parameters == null || parameters.isEmpty())
            return uri;

        StringBuilder builder = new StringBuilder(uri);
        boolean hasQuery = uri.indexOf('?') >= 0;
        for (Map.Entry<String, String> parameter : parameters.entrySet()) {

            if (parameter.getValue() == null)
                continue;

            builder.append(hasQuery ? '&' : '?');
            hasQuery = true;
            builder.append(urlEncode(parameter.getKey()));
            builder.append('=');
            builder.append(urlEncode(parameter.getValue()));

        }

        return builder.toString();

    }

    /**
     * Escapes a string for safe inclusion within HTML text or an HTML
     * attribute value.
     *
     * @param value
     *     The value to escape.
     *
     * @return
     *     The escaped value.
     */
    public static String htmlEscape(String value) {
        if (value == null)
            return "";
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    /**
     * Escapes a value for inclusion within a quoted string in an HTTP header.
     *
     * @param value
     *     The value to escape.
     *
     * @return
     *     The escaped value.
     */
    private static String escapeQuoted(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

}
