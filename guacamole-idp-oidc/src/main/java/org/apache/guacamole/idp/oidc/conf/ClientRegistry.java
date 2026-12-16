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
import com.google.inject.Singleton;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.guacamole.GuacamoleException;

/**
 * Registry of all OIDC clients configured for the Guacamole OIDC Identity
 * Provider. Clients are loaded from the Guacamole environment on first use and
 * then cached.
 */
@Singleton
public class ClientRegistry {

    /**
     * The configuration service used to load clients. This will be null if
     * this registry was created directly from a fixed map of clients.
     */
    private final OIDCIdPConfiguration configuration;

    /**
     * The lazily-loaded map of client IDs to clients. If loading fails, this
     * remains null and loading is retried on the next request.
     */
    private volatile Map<String, OIDCClient> clients;

    /**
     * Creates a new client registry which loads clients from the given
     * configuration service.
     *
     * @param configuration
     *     The configuration service to use to load clients.
     */
    @Inject
    public ClientRegistry(OIDCIdPConfiguration configuration) {
        this.configuration = configuration;
        this.clients = null;
    }

    /**
     * Creates a new client registry with a fixed set of clients. Intended for
     * tests.
     *
     * @param clients
     *     The map of client IDs to clients.
     */
    public ClientRegistry(Map<String, OIDCClient> clients) {
        this.configuration = null;
        this.clients = Collections.unmodifiableMap(
                new LinkedHashMap<>(clients));
    }

    /**
     * Loads all configured clients from the configuration service.
     *
     * @return
     *     An unmodifiable map of client IDs to clients.
     *
     * @throws GuacamoleException
     *     If the client configuration is missing or invalid.
     */
    private Map<String, OIDCClient> loadClients() throws GuacamoleException {

        Map<String, OIDCClient> loaded = new LinkedHashMap<>();
        for (String key : configuration.getClientKeys()) {

            String clientId = configuration.getClientId(key);
            String clientSecret = configuration.getClientSecret(key);
            OIDCClient client = new OIDCClient(
                    clientId,
                    clientSecret,
                    configuration.getClientRedirectUris(key),
                    configuration.getClientScopes(key),
                    configuration.isClientPkceRequired(key));

            if (loaded.put(clientId, client) != null)
                throw new GuacamoleException("Duplicate OIDC client ID \""
                        + clientId + "\" configured by client key \"" + key + "\".");

        }

        return Collections.unmodifiableMap(loaded);

    }

    /**
     * Returns all configured clients, loading them if necessary.
     *
     * @return
     *     An unmodifiable collection of all configured clients.
     *
     * @throws GuacamoleException
     *     If the client configuration is missing or invalid.
     */
    public Collection<OIDCClient> getClients() throws GuacamoleException {
        return getClientMap().values();
    }

    /**
     * Returns the client having the given client ID, if configured.
     *
     * @param clientId
     *     The client ID of the client to retrieve.
     *
     * @return
     *     The client having the given client ID, or null if no such client is
     *     configured.
     *
     * @throws GuacamoleException
     *     If the client configuration is missing or invalid.
     */
    public OIDCClient getClient(String clientId) throws GuacamoleException {
        if (clientId == null)
            return null;
        return getClientMap().get(clientId);
    }

    /**
     * Returns the map of all configured clients, loading it from the
     * configuration service if it has not yet been loaded.
     *
     * @return
     *     An unmodifiable map of client IDs to clients.
     *
     * @throws GuacamoleException
     *     If the client configuration is missing or invalid.
     */
    private Map<String, OIDCClient> getClientMap() throws GuacamoleException {

        Map<String, OIDCClient> current = clients;
        if (current != null)
            return current;

        synchronized (this) {
            current = clients;
            if (current != null)
                return current;
            current = loadClients();
            clients = current;
            return current;
        }

    }

}
