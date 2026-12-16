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

import com.google.inject.Injector;
import javax.inject.Inject;
import javax.servlet.ServletContext;
import javax.ws.rs.ApplicationPath;
import org.glassfish.hk2.api.ServiceLocator;
import org.glassfish.jersey.jackson.JacksonFeature;
import org.glassfish.jersey.server.ResourceConfig;
import org.jvnet.hk2.guice.bridge.api.GuiceBridge;
import org.jvnet.hk2.guice.bridge.api.GuiceIntoHK2Bridge;
import org.slf4j.bridge.SLF4JBridgeHandler;

/**
 * JAX-RS application serving the OpenID Connect Identity Provider endpoints.
 * Dependency injection is bridged to the Guacamole Guice injector, matching
 * the behavior of the main REST API application.
 */
@ApplicationPath("/*")
public class OIDCIdPApplication extends ResourceConfig {

    /**
     * The name of the ServletContext attribute containing the Guacamole Guice
     * injector. This must match the attribute set by
     * org.apache.guacamole.GuacamoleServletContextListener.
     */
    public static final String GUICE_INJECTOR_ATTRIBUTE = "GUAC_GUICE_INJECTOR";

    /**
     * Creates a new OIDC IdP application, bridging Jersey's HK2 dependency
     * injection to the Guacamole Guice injector.
     *
     * @param servletContext
     *     The ServletContext which has already been associated with a Guice
     *     injector via a GuacamoleServletContextListener.
     *
     * @param serviceLocator
     *     The HK2 service locator (injector).
     */
    @Inject
    public OIDCIdPApplication(ServletContext servletContext,
            ServiceLocator serviceLocator) {

        // Bridge Jersey logging (java.util.logging) to SLF4J
        SLF4JBridgeHandler.removeHandlersForRootLogger();
        SLF4JBridgeHandler.install();

        // Bridge HK2 service locator with the Guacamole Guice injector
        Injector guiceInjector = (Injector) servletContext.getAttribute(
                GUICE_INJECTOR_ATTRIBUTE);
        GuiceBridge.getGuiceBridge().initializeGuiceBridge(serviceLocator);
        GuiceIntoHK2Bridge bridge = serviceLocator.getService(
                GuiceIntoHK2Bridge.class);
        bridge.bridgeGuiceInjector(guiceInjector);

        // Scan only the OIDC IdP REST resources
        packages("org.apache.guacamole.idp.oidc.rest");

        // Use Jackson for JSON
        register(JacksonFeature.class);

    }

}
