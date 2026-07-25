package com.firewall;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class FirewallTest {

    // TEST 1: Basic ALLOW
    @Test
    void testBasicAllow() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("ALLOW", sim.simulate("192.168.1.1", 80, "TCP"));
    }

    // TEST 2: Basic DENY
    @Test
    void testBasicDeny() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.2", 443, "TCP", false, 1));
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("DENY", sim.simulate("192.168.1.2", 443, "TCP"));
    }

    // TEST 3: Priority conflict — lower number wins
    @Test
    void testPriorityConflict() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", false, 2)); // DENY priority 2
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));  // ALLOW priority 1
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("ALLOW", sim.simulate("192.168.1.1", 80, "TCP")); // priority 1 wins
    }

    // TEST 4: Overlapping IP — specific rule wins over wildcard
    @Test
    void testOverlappingIP() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));  // ALLOW specific
        rs.addRule(new Rule("*", -1, "*", false, 10));             // DENY wildcard
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("ALLOW", sim.simulate("192.168.1.1", 80, "TCP"));
    }

    // TEST 5: Duplicate rule ignored
    @Test
    void testDuplicateRule() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));
        rs.addRule(new Rule("10.0.0.1", 22, "TCP", true, 1)); // same priority — ignored
        assertEquals(1, rs.getRules().size()); // only 1 rule should exist
    }

    // TEST 6: Unknown protocol — default DENY
    @Test
    void testUnknownProtocol() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("DENY", sim.simulate("192.168.1.1", 80, "FTP")); // FTP not in rules
    }

    // TEST 7: Empty ruleset — default DENY
    @Test
    void testEmptyRuleset() {
        RuleSet rs = new RuleSet();
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("DENY", sim.simulate("192.168.1.1", 80, "TCP"));
    }

    // TEST 8: Wildcard port matches any port
    @Test
    void testWildcardPort() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("192.168.1.9", -1, "TCP", true, 1)); // any port
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("ALLOW", sim.simulate("192.168.1.9", 9999, "TCP"));
    }

    // TEST 9: Wildcard IP matches any IP
    @Test
    void testWildcardIP() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("*", 80, "TCP", true, 1)); // any IP
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("ALLOW", sim.simulate("10.20.30.40", 80, "TCP"));
    }

    // TEST 10: All-deny catch-all
    @Test
    void testCatchAllDeny() {
        RuleSet rs = new RuleSet();
        rs.addRule(new Rule("*", -1, "*", false, 10)); // deny everything
        PacketSimulator sim = new PacketSimulator(rs);
        assertEquals("DENY", sim.simulate("172.16.0.1", 3306, "UDP"));
    }
}