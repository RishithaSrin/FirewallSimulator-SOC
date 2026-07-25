package com.firewall;

public class Main {
    public static void main(String[] args) {

        System.out.println("========== TEST 1: Normal cases ==========");
        RuleSet ruleSet = new RuleSet();
        ruleSet.addRule(new Rule("192.168.1.1", 80, "TCP", true, 1));
        ruleSet.addRule(new Rule("192.168.1.2", 443, "TCP", false, 2));
        ruleSet.addRule(new Rule("*", -1, "*", false, 10));
        ruleSet.listRules();

        PacketSimulator sim = new PacketSimulator(ruleSet);
        sim.simulate("192.168.1.1", 80, "TCP");   // ALLOW
        sim.simulate("192.168.1.2", 443, "TCP");  // DENY
        sim.simulate("10.0.0.1", 22, "TCP");      // DENY catch-all

        System.out.println("\n========== TEST 2: Duplicate rule ==========");
        ruleSet.addRule(new Rule("192.168.1.5", 80, "TCP", true, 1)); // same priority 1 = ignored

        System.out.println("\n========== TEST 3: Unknown protocol ==========");
        sim.simulate("192.168.1.1", 80, "FTP");   // no FTP rule = DENY

        System.out.println("\n========== TEST 4: Empty ruleset ==========");
        RuleSet emptySet = new RuleSet();
        PacketSimulator emptySim = new PacketSimulator(emptySet);
        emptySim.simulate("192.168.1.1", 80, "TCP"); // DENY - no rules

        System.out.println("\n========== TEST 5: Wildcard port ==========");
        RuleSet wildcardSet = new RuleSet();
        wildcardSet.addRule(new Rule("192.168.1.9", -1, "TCP", true, 1)); // allow any port
        PacketSimulator wildcardSim = new PacketSimulator(wildcardSet);
        wildcardSim.simulate("192.168.1.9", 9999, "TCP"); // ALLOW - wildcard port
    }
}