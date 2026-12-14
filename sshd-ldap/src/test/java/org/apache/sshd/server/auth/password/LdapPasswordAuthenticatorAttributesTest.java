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

import javax.naming.Context;

import org.apache.sshd.server.session.ServerSession;
import org.junit.Assert;
import org.junit.Test;

/**
 * Verifies that {@link LdapPasswordAuthenticator} fails closed when the
 * LDAP search did not match any entry.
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

    @Test   // the shape produced by a real search match - only the entry's DN is mapped
    public void testAuthoritativeOnlyEntryAccepted() {
        Map<String, Object> attrs = Collections.<String, Object>singletonMap(Context.AUTHORITATIVE, "uid=user,ou=People,dc=sshd,dc=apache,dc=org");
        Assert.assertTrue("Entry with only its DN mapped should authenticate",
                auth.authenticate("user", "password", session, attrs));
    }
}
