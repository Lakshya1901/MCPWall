package com.mcpwall.dlp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class DlpRedactor {
    private static final Pattern PRIVATE_KEY = Pattern.compile(
            "-----(BEGIN|END) ((?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?)-----",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern AWS_ACCESS_KEY = Pattern.compile("(?:AKIA|ASIA)[A-Z0-9]{16}");
    private static final Pattern JWT = Pattern.compile(
            "(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{4,}+\\.[A-Za-z0-9_-]*+\\.[A-Za-z0-9_-]*+"
                    + "(?:\\.[A-Za-z0-9_-]++\\.[A-Za-z0-9_-]++)?(?![A-Za-z0-9_-]|\\.[A-Za-z0-9_-])");
    private static final String EMAIL_LOCAL = "[\\p{L}\\p{N}\\p{M}.!#$%&'*+/=?^_`{|}~-]";
    private static final String DOMAIN_LABEL = "[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?";
    private static final Pattern EMAIL = Pattern.compile(
            "(?<!" + EMAIL_LOCAL + ")" + EMAIL_LOCAL + "{1,64}@"
                    + "(?:" + DOMAIN_LABEL + "\\.){1,127}+"
                    + "(?:xn--[A-Za-z0-9-]{1,59}|[\\p{L}]{2,63})(?![\\p{L}\\p{N}-])",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CREDIT_CARD = Pattern.compile(
            "(?<![0-9])(?<![0-9][ -])[0-9](?:[ -]?[0-9]){12,18}(?![ -]?[0-9])");
    private static final Pattern PHONE = Pattern.compile(
            "(?<![\\p{L}\\p{N}+-])(?:\\+?[0-9]|\\([0-9]{2,4}\\))"
                    + "(?:[ .-]?(?:[0-9]|\\([0-9]{2,4}\\))){6,14}(?![\\p{L}\\p{N}-])");
    // At least 23 distinct characters are needed to exceed 4.5 bits of Shannon entropy.
    private static final Pattern ENTROPY_CANDIDATE = Pattern.compile("[A-Za-z0-9_+/-]{23,}+={0,2}");

    public JsonNode redact(JsonNode data) {
        if (data == null) {
            return null;
        }
        if (data.isObject()) {
            ObjectNode result = JsonNodeFactory.instance.objectNode();
            Map<String, Integer> nextSuffix = new HashMap<>();
            for (var field : data.properties()) {
                String name = redactText(field.getKey());
                String uniqueName = name;
                if (result.has(name)) {
                    int suffix = nextSuffix.getOrDefault(name, 2);
                    do {
                        uniqueName = name + "#" + suffix++;
                    } while (result.has(uniqueName));
                    nextSuffix.put(name, suffix);
                }
                result.set(uniqueName, redact(field.getValue()));
            }
            return result;
        }
        if (data.isArray()) {
            var result = JsonNodeFactory.instance.arrayNode(data.size());
            data.forEach(value -> result.add(redact(value)));
            return result;
        }
        if (data.isTextual() || data.isIntegralNumber()) {
            String original = data.asText();
            String redacted = redactText(original);
            return original.equals(redacted) ? data : TextNode.valueOf(redacted);
        }
        if (data.isFloatingPointNumber()) {
            var number = data.decimalValue().stripTrailingZeros();
            long digits = (long) number.precision() - number.scale();
            if (number.scale() <= 0 && digits >= 7 && digits <= 19) {
                String whole = number.toPlainString();
                String redacted = redactText(whole);
                if (!whole.equals(redacted)) return TextNode.valueOf(redacted);
            }
        }
        return data;
    }

    private static String redactText(String text) {
        text = redactPrivateKeys(text);
        text = JWT.matcher(text).replaceAll("[REDACTED:JWT]");
        text = EMAIL.matcher(text).replaceAll("[REDACTED:EMAIL]");
        text = AWS_ACCESS_KEY.matcher(text).replaceAll("[REDACTED:AWS_ACCESS_KEY]");
        text = ENTROPY_CANDIDATE.matcher(text).replaceAll(match ->
                shannonEntropy(match.group()) > 4.5 ? "[REDACTED:HIGH_ENTROPY]" : match.group());
        text = CREDIT_CARD.matcher(text).replaceAll(match ->
                passesLuhn(match.group()) ? "[REDACTED:CREDIT_CARD]" : match.group());
        return PHONE.matcher(text).replaceAll(match ->
                isPhone(match.group()) ? "[REDACTED:PHONE]" : match.group());
    }

    private static String redactPrivateKeys(String text) {
        Matcher fence = PRIVATE_KEY.matcher(text);
        if (!fence.find()) {
            return text;
        }
        StringBuilder result = new StringBuilder();
        int position = 0;
        do {
            result.append(text, position, fence.start()).append("[REDACTED:PRIVATE_KEY]");
            position = fence.end();
            if (fence.group(1).equalsIgnoreCase("BEGIN")) {
                String keyType = fence.group(2);
                do {
                    if (!fence.find()) {
                        return result.toString();
                    }
                } while (!fence.group(1).equalsIgnoreCase("END")
                        || !keyType.equalsIgnoreCase(fence.group(2)));
                position = fence.end();
            }
        } while (fence.find());
        return result.append(text, position, text.length()).toString();
    }

    private static boolean passesLuhn(String candidate) {
        int sum = 0;
        boolean doubleDigit = false;
        for (int index = candidate.length() - 1; index >= 0; index--) {
            char character = candidate.charAt(index);
            if (character == ' ' || character == '-') {
                continue;
            }
            int digit = character - '0';
            if (doubleDigit) {
                digit *= 2;
                if (digit > 9) {
                    digit -= 9;
                }
            }
            sum += digit;
            doubleDigit = !doubleDigit;
        }
        return sum % 10 == 0;
    }

    private static boolean isPhone(String candidate) {
        long digits = candidate.chars().filter(Character::isDigit).count();
        if (candidate.startsWith("+")) {
            return digits >= 8 && digits <= 15;
        }
        return digits == 10 || (digits == 11 && (candidate.startsWith("1") || candidate.startsWith("0")))
                || (digits == 7 && (candidate.indexOf('-') >= 0 || candidate.indexOf('.') >= 0));
    }

    private static double shannonEntropy(String token) {
        int[] frequencies = new int[128];
        for (int index = 0; index < token.length(); index++) {
            frequencies[token.charAt(index)]++;
        }
        double entropy = 0;
        for (int frequency : frequencies) {
            if (frequency != 0) {
                double probability = (double) frequency / token.length();
                entropy -= probability * (Math.log(probability) / Math.log(2));
            }
        }
        return entropy;
    }
}
