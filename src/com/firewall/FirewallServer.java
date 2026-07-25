package com.firewall;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.util.*;

public class FirewallServer {

    static RuleSet ruleSet = new RuleSet();

    public static void main(String[] args) throws Exception {

        // === KNOWN MALICIOUS IPs - HIGHEST PRIORITY ===
        ruleSet.addRule(new Rule("185.220.101.1", -1,   "*",   false, 1));
        ruleSet.addRule(new Rule("45.33.32.156",  -1,   "*",   false, 2));
        ruleSet.addRule(new Rule("198.20.69.74",  -1,   "*",   false, 3));

        // === MANAGEMENT & INFRASTRUCTURE ===
        ruleSet.addRule(new Rule("10.0.0.1",      22,   "TCP", true,  4));
        ruleSet.addRule(new Rule("10.0.0.2",      3389, "TCP", true,  5));
        ruleSet.addRule(new Rule("10.0.0.0",      161,  "UDP", true,  6));

        // === WEB TRAFFIC ===
        ruleSet.addRule(new Rule("*",             80,   "TCP", true,  7));
        ruleSet.addRule(new Rule("*",             443,  "TCP", true,  8));
        ruleSet.addRule(new Rule("*",             8080, "TCP", true,  9));

        // === DNS & EMAIL ===
        ruleSet.addRule(new Rule("*",             53,   "UDP", true,  10));
        ruleSet.addRule(new Rule("*",             25,   "TCP", true,  11));
        ruleSet.addRule(new Rule("*",             993,  "TCP", true,  12));

        // === DATABASE - INTERNAL ONLY ===
        ruleSet.addRule(new Rule("192.168.1.0",   3306, "TCP", true,  13));
        ruleSet.addRule(new Rule("192.168.1.0",   5432, "TCP", true,  14));
        ruleSet.addRule(new Rule("*",             3306, "TCP", false, 15));
        ruleSet.addRule(new Rule("*",             5432, "TCP", false, 16));

        // === SECURITY BLOCKS ===
        ruleSet.addRule(new Rule("*",             23,   "TCP", false, 17));
        ruleSet.addRule(new Rule("*",             21,   "TCP", false, 18));
        ruleSet.addRule(new Rule("*",             137,  "UDP", false, 19));
        ruleSet.addRule(new Rule("*",             445,  "TCP", false, 20));
        ruleSet.addRule(new Rule("*",             1433, "TCP", false, 21));

        // === CATCH ALL ===
        ruleSet.addRule(new Rule("*",             -1,   "*",   false, 99));

        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/rules",    FirewallServer::handleRules);
        server.createContext("/add",      FirewallServer::handleAdd);
        server.createContext("/remove",   FirewallServer::handleRemove);
        server.createContext("/simulate", FirewallServer::handleSimulate);
        server.start();
        System.out.println("==========================================");
        System.out.println("  Firewall Server - Rishitha S");
        System.out.println("  Running at http://localhost:8080");
        System.out.println("  22 enterprise rules loaded");
        System.out.println("==========================================");
    }

    static void handleRules(HttpExchange exchange) throws IOException {
        addCORS(exchange);
        if (exchange.getRequestMethod().equals("OPTIONS")) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        StringBuilder sb = new StringBuilder("[");
        List<Rule> rules = ruleSet.getRules();
        for (int i = 0; i < rules.size(); i++) {
            Rule r = rules.get(i);
            sb.append("{")
              .append("\"ip\":\"").append(r.getIpAddress()).append("\",")
              .append("\"port\":").append(r.getPort()).append(",")
              .append("\"protocol\":\"").append(r.getProtocol()).append("\",")
              .append("\"allow\":").append(r.isAllow()).append(",")
              .append("\"priority\":").append(r.getPriority())
              .append("}");
            if (i < rules.size() - 1) sb.append(",");
        }
        sb.append("]");
        sendResponse(exchange, 200, sb.toString());
    }

    static void handleAdd(HttpExchange exchange) throws IOException {
        addCORS(exchange);
        if (exchange.getRequestMethod().equals("OPTIONS")) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        Map<String, String> params = parseBody(exchange);
        String ip       = params.getOrDefault("ip", "*");
        int port        = Integer.parseInt(params.getOrDefault("port", "-1"));
        String protocol = params.getOrDefault("protocol", "*").toUpperCase();
        boolean allow   = params.getOrDefault("action", "DENY").equalsIgnoreCase("ALLOW");
        int priority    = Integer.parseInt(params.getOrDefault("priority", "5"));
        ruleSet.addRule(new Rule(ip, port, protocol, allow, priority));
        sendResponse(exchange, 200, "{\"status\":\"ok\"}");
    }

    static void handleRemove(HttpExchange exchange) throws IOException {
        addCORS(exchange);
        if (exchange.getRequestMethod().equals("OPTIONS")) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        Map<String, String> params = parseBody(exchange);
        int priority = Integer.parseInt(params.getOrDefault("priority", "-1"));
        ruleSet.removeRule(priority);
        sendResponse(exchange, 200, "{\"status\":\"ok\"}");
    }

    static void handleSimulate(HttpExchange exchange) throws IOException {
        addCORS(exchange);
        if (exchange.getRequestMethod().equals("OPTIONS")) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }
        Map<String, String> params = parseBody(exchange);
        String ip       = params.getOrDefault("ip", "0.0.0.0");
        int port        = Integer.parseInt(params.getOrDefault("port", "80"));
        String protocol = params.getOrDefault("protocol", "TCP").toUpperCase();
        PacketSimulator sim = new PacketSimulator(ruleSet);
        String verdict = sim.simulate(ip, port, protocol);

        String matchedRule = "Default DENY";
        for (Rule r : ruleSet.getRules()) {
            boolean ipMatch    = r.getIpAddress().equals("*") || r.getIpAddress().equals(ip);
            boolean portMatch  = r.getPort() == -1 || r.getPort() == port;
            boolean protoMatch = r.getProtocol().equals("*") || r.getProtocol().equals(protocol);
            if (ipMatch && portMatch && protoMatch) {
                matchedRule = "Rule #" + r.getPriority() + " (" + r.getIpAddress() + ":" + r.getPort() + " " + r.getProtocol() + ")";
                break;
            }
        }
        sendResponse(exchange, 200,
            "{\"verdict\":\"" + verdict + "\",\"matchedRule\":\"" + matchedRule + "\"}");
    }

    static void addCORS(HttpExchange exchange) throws IOException {
        exchange.getResponseHeaders().add("Access-Control-Allow-Origin",  "*");
        exchange.getResponseHeaders().add("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().add("Access-Control-Allow-Headers", "Content-Type");
        exchange.getResponseHeaders().add("Content-Type", "application/json");
    }

    static void sendResponse(HttpExchange exchange, int code, String body) throws IOException {
        byte[] bytes = body.getBytes();
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.getResponseBody().close();
    }

    static Map<String, String> parseBody(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes());
        Map<String, String> map = new HashMap<>();
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2)
                map.put(URLDecoder.decode(kv[0], "UTF-8"),
                        URLDecoder.decode(kv[1], "UTF-8"));
        }
        return map;
    }
}