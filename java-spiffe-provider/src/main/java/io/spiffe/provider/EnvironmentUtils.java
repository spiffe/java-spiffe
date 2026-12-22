package io.spiffe.provider;

import org.apache.commons.lang3.StringUtils;

import java.security.Security;

/**
 * Utility class to get value from the environment.
 */
final class EnvironmentUtils {

    private EnvironmentUtils() {
    }

    /**
     * Looks for a variable name defined in the environment.
     * It first looks in the {@link System} properties, if it is not defined or is a blank value,
     * it looks in the {@link Security} properties, if it is not defined or is a blank value,
     * returns the defaultValue.
     * @param variableName the key of the variable to look for in the environment
     * @param defaultValue the value that is returned if the variable has no value in the environment
     * @return a String with a value
     */
    static String getProperty(final String variableName, final String defaultValue) {
        final String value = getProperty(variableName);
        if (StringUtils.isNotBlank(value)) {
            return value;
        }

        return defaultValue;
    }

    /**
     * Looks for a variable name defined in the environment.
     * It first looks in the {@link System} properties, if it is not defined or is a blank value,
     * it looks in the {@link Security} properties.
     * @param variableName the key of the variable to look for in the environment
     * @return a String with a value, empty if the variable has no value in the environment
     */
    static String getProperty(final String variableName) {
        String value;
        value = System.getProperty(variableName);
        if (StringUtils.isNotBlank(value)) {
            return value;
        }
        value = Security.getProperty(variableName);
        if (StringUtils.isNotBlank(value)) {
            return value;
        }
        return "";
    }
}
