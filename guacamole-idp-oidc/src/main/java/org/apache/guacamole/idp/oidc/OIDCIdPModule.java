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

import com.google.inject.Scopes;
import com.google.inject.servlet.ServletModule;
import java.util.Collections;
import org.apache.guacamole.idp.oidc.conf.ClientRegistry;
import org.apache.guacamole.idp.oidc.conf.OIDCIdPConfiguration;
import org.apache.guacamole.idp.oidc.sign.SigningKeyService;
import org.apache.guacamole.idp.oidc.token.AccessTokenService;
import org.apache.guacamole.idp.oidc.token.AuthorizationCodeService;
import org.apache.guacamole.idp.oidc.token.IdTokenService;
import org.glassfish.jersey.servlet.ServletProperties;

/**
 * Guice module which mounts the OpenID Connect Identity Provider endpoints at
 * "/oidc/*" within the Guacamole web application and binds the services used
 * by those endpoints.
 */
public class OIDCIdPModule extends ServletModule {

    /**
     * The path beneath the Guacamole context at which the OIDC IdP endpoints
     * are served.
     */
    public static final String OIDC_PATH = "/oidc/*";

    @Override
    protected void configureServlets() {

        // Bind OIDC IdP services as singletons
        bind(OIDCIdPConfiguration.class).in(Scopes.SINGLETON);
        bind(ClientRegistry.class).in(Scopes.SINGLETON);
        bind(SigningKeyService.class).in(Scopes.SINGLETON);
        bind(AuthorizationCodeService.class).in(Scopes.SINGLETON);
        bind(AccessTokenService.class).in(Scopes.SINGLETON);
        bind(IdTokenService.class).in(Scopes.SINGLETON);

        // Serve OIDC endpoints using a dedicated Jersey servlet (separate
        // instance and JAX-RS application from the main REST API)
        bind(OIDCServlet.class).in(Scopes.SINGLETON);
        serve(OIDC_PATH).with(OIDCServlet.class,
                Collections.singletonMap(
                        ServletProperties.JAXRS_APPLICATION_CLASS,
                        OIDCIdPApplication.class.getName()));

    }

}
