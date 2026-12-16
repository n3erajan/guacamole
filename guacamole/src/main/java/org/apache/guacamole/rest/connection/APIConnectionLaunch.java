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

package org.apache.guacamole.rest.connection;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonInclude.Include;

/**
 * The launch details of a web connection, describing where and how the user's
 * browser should be directed when the connection is launched. These details
 * are exposed only for web connections and only to users with permission to
 * read the connection.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(value=Include.NON_NULL)
public class APIConnectionLaunch {

    /**
     * The protocol of the connection being launched. Currently, this is
     * always "web".
     */
    private String protocol;

    /**
     * The HTTP or HTTPS URL to which the user's browser should be directed.
     */
    private String url;

    /**
     * The mode in which the URL should be opened, either "same-tab" or
     * "new-tab".
     */
    private String openMode;

    /**
     * Creates an empty APIConnectionLaunch.
     */
    public APIConnectionLaunch() {
    }

    /**
     * Creates a new APIConnectionLaunch with the given protocol, URL, and
     * open mode.
     *
     * @param protocol
     *     The protocol of the connection being launched.
     *
     * @param url
     *     The HTTP or HTTPS URL to which the user's browser should be
     *     directed.
     *
     * @param openMode
     *     The mode in which the URL should be opened, either "same-tab" or
     *     "new-tab".
     */
    public APIConnectionLaunch(String protocol, String url, String openMode) {
        this.protocol = protocol;
        this.url = url;
        this.openMode = openMode;
    }

    /**
     * Returns the protocol of the connection being launched.
     *
     * @return
     *     The protocol of the connection being launched.
     */
    public String getProtocol() {
        return protocol;
    }

    /**
     * Sets the protocol of the connection being launched.
     *
     * @param protocol
     *     The protocol of the connection being launched.
     */
    public void setProtocol(String protocol) {
        this.protocol = protocol;
    }

    /**
     * Returns the HTTP or HTTPS URL to which the user's browser should be
     * directed.
     *
     * @return
     *     The URL to which the user's browser should be directed.
     */
    public String getUrl() {
        return url;
    }

    /**
     * Sets the HTTP or HTTPS URL to which the user's browser should be
     * directed.
     *
     * @param url
     *     The URL to which the user's browser should be directed.
     */
    public void setUrl(String url) {
        this.url = url;
    }

    /**
     * Returns the mode in which the URL should be opened, either "same-tab"
     * or "new-tab".
     *
     * @return
     *     The mode in which the URL should be opened.
     */
    public String getOpenMode() {
        return openMode;
    }

    /**
     * Sets the mode in which the URL should be opened, either "same-tab" or
     * "new-tab".
     *
     * @param openMode
     *     The mode in which the URL should be opened.
     */
    public void setOpenMode(String openMode) {
        this.openMode = openMode;
    }

}
