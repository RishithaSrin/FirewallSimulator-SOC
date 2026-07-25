package com.firewall;

public class PacketSimulator {

    private RuleSet ruleSet;

    public PacketSimulator(RuleSet ruleSet) {
        this.ruleSet = ruleSet;
    }

    public String simulate(String ip, int port, String protocol) {
        System.out.println("\n--- Simulating Packet ---");
        System.out.println("IP: " + ip + " | Port: " + port + " | Protocol: " + protocol);

        // Edge case: empty ruleset
        if (ruleSet.getRules().isEmpty()) {
            System.out.println("No rules defined.");
            System.out.println("Verdict: DENY (no rules)");
            return "DENY";
        }

        // First pass — specific IP rules (non-wildcard) checked first
        // This ensures known malicious IPs are blocked even if a wildcard ALLOW exists
        for (Rule rule : ruleSet.getRules()) {
            if (rule.getIpAddress().equals("*")) continue;
            boolean ipMatch    = rule.getIpAddress().equals(ip);
            boolean portMatch  = rule.getPort() == -1 || rule.getPort() == port;
            boolean protoMatch = rule.getProtocol().equals("*") || rule.getProtocol().equals(protocol);
            if (ipMatch && portMatch && protoMatch) {
                System.out.println("Matched Rule: " + rule);
                String verdict = rule.isAllow() ? "ALLOW" : "DENY";
                System.out.println("Verdict: " + verdict);
                return verdict;
            }
        }

        // Second pass — wildcard IP rules
        for (Rule rule : ruleSet.getRules()) {
            if (!rule.getIpAddress().equals("*")) continue;
            boolean portMatch  = rule.getPort() == -1 || rule.getPort() == port;
            boolean protoMatch = rule.getProtocol().equals("*") || rule.getProtocol().equals(protocol);
            if (portMatch && protoMatch) {
                System.out.println("Matched Rule: " + rule);
                String verdict = rule.isAllow() ? "ALLOW" : "DENY";
                System.out.println("Verdict: " + verdict);
                return verdict;
            }
        }

        // No rule matched
        System.out.println("No matching rule found.");
        System.out.println("Verdict: DENY (default)");
        return "DENY";
    }
}