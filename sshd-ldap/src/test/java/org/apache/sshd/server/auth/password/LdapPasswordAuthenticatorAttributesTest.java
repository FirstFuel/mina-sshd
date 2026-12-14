/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.sshd.server.auth.password;

import java.util.Collections;
import java.util.Map;

import org.apache.sshd.server.session.ServerSession;
import org.junit.Assert;
import org.junit.Test;

/**
 * Verifies that {@link LdapPasswordAuthenticator} fails closed when the
 * LDAP search did not match any entry (RAIN-6944).
 */
public class LdapPasswordAuthenticatorAttributesTest {
    private final LdapPasswordAuthenticator auth = new LdapPasswordAuthenticator();
    // the session is not consulted by the attributes check
    private final ServerSession session = null;

    @Test
    public void testEmptyAttributesRejected() {
        Assert.assertFalse("Empty LDAP result must not authenticate",
                auth.authenticate("user", "wrong-password", session, Collections.<String, Object>emptyMap()));
    }

    @Test
    public void testNullAttributesRejected() {
        Assert.assertFalse("Null LDAP result must not authenticate",
                auth.authenticate("user", "wrong-password", session, null));
    }

    @Test
    public void testMatchedEntryAccepted() {
        Map<String, Object> attrs = Collections.<String, Object>singletonMap("uid", "user");
        Assert.assertTrue("Matched LDAP entry should authenticate",
                auth.authenticate("user", "password", session, attrs));
    }
}
