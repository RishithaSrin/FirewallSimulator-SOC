package com.firewall;

public class Rule {

    private String ipAddress;
    private int port;
    private String protocol;
    private boolean allow;
    private int priority;

    public Rule(String ipAddress, int port, String protocol, boolean allow, int priority) {
        this.ipAddress = ipAddress;
        this.port = port;
        this.protocol = protocol;
        this.allow = allow;
        this.priority = priority;
    }

    public String getIpAddress() { return ipAddress; }
    public int getPort()         { return port; }
    public String getProtocol()  { return protocol; }
    public boolean isAllow()     { return allow; }
    public int getPriority()     { return priority; }

    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
    public void setPort(int port)               { this.port = port; }
    public void setProtocol(String protocol)    { this.protocol = protocol; }
    public void setAllow(boolean allow)         { this.allow = allow; }
    public void setPriority(int priority)       { this.priority = priority; }

    @Override
    public String toString() {
        return String.format("[Priority %d] %s %s:%d (%s)",
            priority,
            allow ? "ALLOW" : "DENY",
            ipAddress,
            port,
            protocol
        );
    }
}