package com.firewall;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class RuleSet {

    private List<Rule> rules = new ArrayList<>();

    public void addRule(Rule rule) {
        // Edge case: block duplicate priority numbers
        for (Rule existing : rules) {
            if (existing.getPriority() == rule.getPriority()) {
                System.out.println("Duplicate priority " + rule.getPriority() + " — rule ignored.");
                return;
            }
        }
        rules.add(rule);
        Collections.sort(rules, (a, b) -> a.getPriority() - b.getPriority());
    }

    public void removeRule(int priority) {
        rules.removeIf(r -> r.getPriority() == priority);
    }

    public List<Rule> getRules() {
        return rules;
    }

    public void listRules() {
        if (rules.isEmpty()) {
            System.out.println("No rules defined.");
            return;
        }
        System.out.println("--- Active Rules ---");
        for (Rule r : rules) {
            System.out.println(r);
        }
    }
}