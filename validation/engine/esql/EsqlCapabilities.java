package org.elasticsearch.xpack.esql.action;

// None of the tested commands uses EXTERNAL.
public final class EsqlCapabilities {
    public enum Cap {
        EXTERNAL_COMMAND;
        public boolean isEnabled() { return false; }
    }
}
