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
package org.apache.sshd.agent;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.sshd.agent.local.AgentForwardedChannel;
import org.apache.sshd.agent.local.LocalAgentFactory;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.future.OpenFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.FactoryManager;
import org.apache.sshd.common.NamedFactory;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.channel.Channel;
import org.apache.sshd.common.session.ConnectionService;
import org.apache.sshd.common.session.helpers.AbstractSession;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.util.test.BaseTestSupport;
import org.apache.sshd.util.test.BogusChannel;
import org.junit.Test;

/**
 * Checks that the client accepts agent channels only once it requested agent forwarding.
 */
public class AgentForwardingRequestTest extends BaseTestSupport {
    public AgentForwardingRequestTest() {
        super();
    }

    @Test
    public void testAgentChannelRefusedWhenNotRequested() throws Exception {
        runAgentChannelOpen(false);
    }

    @Test
    public void testAgentChannelAcceptedWhenRequested() throws Exception {
        runAgentChannelOpen(true);
    }

    @Test
    public void testChannelFactoriesMergedWithForwarders() throws Exception {
        try (SshClient client = setupTestClient()) {
            NamedFactory<Channel> custom = new NamedFactory<Channel>() {
                @Override
                public String getName() {
                    return "custom-channel@test";
                }

                @Override
                public Channel create() {
                    return new BogusChannel();
                }
            };
            List<NamedFactory<Channel>> original = new ArrayList<>(client.getChannelFactories());
            original.add(custom);
            client.setChannelFactories(original);

            LocalAgentFactory agentFactory = new LocalAgentFactory();
            client.setAgentFactory(agentFactory);
            client.start();

            List<NamedFactory<Channel>> merged = client.getChannelFactories();
            for (NamedFactory<Channel> f : original) {
                assertTrue("Missing original factory " + f.getName(), merged.contains(f));
            }
            for (NamedFactory<Channel> f : agentFactory.getChannelForwardingFactories(client)) {
                assertTrue("Missing forwarding factory " + f.getName(), merged.contains(f));
            }
            assertEquals("Unexpected merged size",
                    original.size() + agentFactory.getChannelForwardingFactories(client).size(), merged.size());
            client.stop();
        }
    }

    private void runAgentChannelOpen(boolean requestForwarding) throws Exception {
        final AtomicInteger agentClients = new AtomicInteger();
        LocalAgentFactory agentFactory = new LocalAgentFactory() {
            @Override
            public SshAgent createClient(FactoryManager manager) throws IOException {
                agentClients.incrementAndGet();
                return super.createClient(manager);
            }
        };

        try (SshServer sshd = setupTestServer()) {
            sshd.start();

            try (SshClient client = setupTestClient()) {
                client.setAgentFactory(agentFactory);
                client.start();

                try (ClientSession session = client.connect(getCurrentTestName(), TEST_LOCALHOST, sshd.getPort())
                        .verify(7L, TimeUnit.SECONDS).getSession()) {
                    session.addPasswordIdentity(getCurrentTestName());
                    session.auth().verify(11L, TimeUnit.SECONDS);
                    agentClients.set(0);    // ignore agent use during authentication

                    try (ChannelShell shell = session.createShellChannel()) {
                        shell.setAgentForwarding(requestForwarding);
                        shell.open().verify(9L, TimeUnit.SECONDS);

                        List<AbstractSession> serverSessions = sshd.getActiveSessions();
                        assertEquals("Unexpected server sessions count", 1, serverSessions.size());
                        ConnectionService service = serverSessions.get(0).getService(ConnectionService.class);

                        TestAgentChannel channel = new TestAgentChannel(SshAgentServer.DEFAULT_PROXY_CHANNEL_TYPE);
                        service.registerChannel(channel);
                        OpenFuture future = channel.open();
                        assertTrue("Agent channel open not completed", future.await(9L, TimeUnit.SECONDS));

                        if (requestForwarding) {
                            assertTrue("Agent channel not opened", future.isOpened());
                            assertEquals("Agent client not created", 1, agentClients.get());
                        } else {
                            assertFalse("Agent channel unexpectedly opened", future.isOpened());
                            assertEquals("Mismatched open failure reason",
                                    SshConstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, channel.getOpenFailureReason());
                            assertEquals("Agent client unexpectedly created", 0, agentClients.get());
                        }
                        channel.close(true);
                    }
                } finally {
                    client.stop();
                }
            } finally {
                sshd.stop(true);
            }
        }
    }

    private static class TestAgentChannel extends AgentForwardedChannel {
        TestAgentChannel(String channelType) {
            super(channelType);
        }

        int getOpenFailureReason() {
            return openFailureReason;
        }
    }
}
