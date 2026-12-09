package com.mcpwall.guardrails;

import net.sf.jsqlparser.expression.BinaryExpression;
import net.sf.jsqlparser.expression.Expression;
import net.sf.jsqlparser.expression.LongValue;
import net.sf.jsqlparser.expression.StringValue;
import net.sf.jsqlparser.expression.operators.conditional.AndExpression;
import net.sf.jsqlparser.expression.operators.conditional.OrExpression;
import net.sf.jsqlparser.expression.operators.relational.EqualsTo;
import net.sf.jsqlparser.expression.operators.relational.GreaterThan;
import net.sf.jsqlparser.expression.operators.relational.GreaterThanEquals;
import net.sf.jsqlparser.expression.operators.relational.IsNullExpression;
import net.sf.jsqlparser.expression.operators.relational.MinorThan;
import net.sf.jsqlparser.expression.operators.relational.MinorThanEquals;
import net.sf.jsqlparser.expression.operators.relational.NotEqualsTo;
import net.sf.jsqlparser.parser.CCJSqlParserUtil;
import net.sf.jsqlparser.parser.ParseException;
import net.sf.jsqlparser.schema.Column;
import net.sf.jsqlparser.schema.Table;
import net.sf.jsqlparser.statement.select.AllColumns;
import net.sf.jsqlparser.statement.select.PlainSelect;
import net.sf.jsqlparser.statement.select.SelectItem;

import java.math.BigInteger;
import java.util.Locale;
import java.util.Set;
import java.util.StringJoiner;
import java.util.regex.Pattern;

public final class SqlAstGuardrail {
    public record Result(String reason, String sql) {}

    private static final int MAX_SQL_LENGTH = 4_096;
    private static final int MAX_PREDICATE_DEPTH = 32;
    // Standard quoted strings admit doubled quotes and omit backslashes and control characters.
    private static final String QUOTED_LITERAL = "'(?:[\\x20-\\x26\\x28-\\x5b\\x5d-\\x7e]|'')*+'";
    private static final Pattern TOKEN = Pattern.compile(QUOTED_LITERAL + "|[A-Za-z0-9_]+|<>|!=|<=|>=|[.,*=<>]|[ \\t\\r\\n]+");
    private static final Pattern STRING_LITERAL = Pattern.compile(QUOTED_LITERAL);
    private static final Pattern QUALIFIED_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*){0,2}");
    private static final Pattern DECIMAL = Pattern.compile("[0-9]+");
    private static final Set<Class<?>> COMPARISONS = Set.of(EqualsTo.class, NotEqualsTo.class, GreaterThan.class,
            GreaterThanEquals.class, MinorThan.class, MinorThanEquals.class);

    private final BigInteger maxRows;

    public SqlAstGuardrail(int maxRows) {
        this.maxRows = BigInteger.valueOf(maxRows);
    }

    public Result inspect(String sql) {
        if (sql.length() > MAX_SQL_LENGTH) {
            return new Result("SQL_UNSUPPORTED", null);
        }
        String input = sql.strip();
        if (input.endsWith(";")) {
            input = input.substring(0, input.length() - 1).stripTrailing();
        }
        String original = normalizedTokens(input);
        if (original == null || original.isEmpty()) {
            return new Result("SQL_UNSUPPORTED", null);
        }
        try {
            var parsed = CCJSqlParserUtil.newParser(input).withAllowComplexParsing(false).Statement();
            if (!(parsed instanceof PlainSelect select)) {
                return new Result("SQL_SELECT_ONLY", null);
            }
            var limit = select.getLimit();
            if (limit == null) {
                return new Result("SQL_LIMIT_REQUIRED", null);
            }
            if (!(limit.getRowCount() instanceof LongValue rows) || !DECIMAL.matcher(rows.toString()).matches()) {
                return new Result("SQL_UNSUPPORTED", null);
            }
            BigInteger rowCount = new BigInteger(rows.toString());
            if (rowCount.compareTo(maxRows) > 0) {
                return new Result("SQL_LIMIT_EXCEEDED", null);
            }
            String canonical = rebuild(select, rows.toString());
            // Only forward what the supported AST nodes express. The round trip also rejects parser-ignored tokens.
            if (canonical == null || !original.equals(normalizedTokens(canonical))) {
                return new Result("SQL_UNSUPPORTED", null);
            }
            return new Result("ALLOW", canonical);
        } catch (ParseException | RuntimeException e) {
            return new Result("SQL_PARSE_ERROR", null);
        }
    }

    private static String rebuild(PlainSelect select, String rows) {
        StringJoiner columns = new StringJoiner(", ");
        for (SelectItem<?> item : select.getSelectItems()) {
            var expression = item.getExpression();
            String value = expression.toString();
            boolean accepted = switch (expression) {
                case Column ignored -> QUALIFIED_NAME.matcher(value).matches();
                case LongValue ignored -> DECIMAL.matcher(value).matches();
                case AllColumns ignored -> "*".equals(value);
                default -> false;
            };
            if (item.getAlias() != null || !accepted) {
                return null;
            }
            columns.add(value);
        }
        String from = "";
        if (select.getFromItem() != null) {
            if (!(select.getFromItem() instanceof Table table)
                    || !QUALIFIED_NAME.matcher(table.getFullyQualifiedName()).matches()) {
                return null;
            }
            from = " FROM " + table.getFullyQualifiedName();
        }
        String where = "";
        if (select.getWhere() != null) {
            String predicate = predicate(select.getWhere(), 0);
            if (predicate == null) {
                return null;
            }
            where = " WHERE " + predicate;
        }
        String order = "";
        if (select.getOrderByElements() != null) {
            StringJoiner elements = new StringJoiner(", ");
            for (var element : select.getOrderByElements()) {
                String column = columnName(element.getExpression());
                if (column == null) {
                    return null;
                }
                if (element.isAscDescPresent()) {
                    column += element.isAsc() ? " ASC" : " DESC";
                }
                elements.add(column);
            }
            order = " ORDER BY " + elements;
        }
        return "SELECT " + columns + from + where + order + " LIMIT " + rows;
    }

    private static String predicate(Expression expression, int depth) {
        if (depth >= MAX_PREDICATE_DEPTH) {
            return null;
        }
        if (expression instanceof IsNullExpression test) {
            String column = columnName(test.getLeftExpression());
            return column == null ? null : column + (test.isNot() ? " IS NOT NULL" : " IS NULL");
        }
        if (!(expression instanceof BinaryExpression binary)) {
            return null;
        }
        String left;
        String right;
        if (binary instanceof AndExpression || binary instanceof OrExpression) {
            left = predicate(binary.getLeftExpression(), depth + 1);
            right = predicate(binary.getRightExpression(), depth + 1);
        } else if (COMPARISONS.contains(binary.getClass())) {
            left = columnName(binary.getLeftExpression());
            right = literal(binary.getRightExpression());
        } else {
            return null;
        }
        return left == null || right == null ? null : left + " " + binary.getStringExpression() + " " + right;
    }

    private static String columnName(Expression expression) {
        return expression instanceof Column column && QUALIFIED_NAME.matcher(column.toString()).matches()
                ? column.toString() : null;
    }

    private static String literal(Expression expression) {
        String value = expression.toString();
        if ((expression instanceof LongValue && DECIMAL.matcher(value).matches())
                || (expression instanceof StringValue && STRING_LITERAL.matcher(value).matches())) {
            return value;
        }
        return null;
    }

    private static String normalizedTokens(String sql) {
        var matcher = TOKEN.matcher(sql);
        StringJoiner tokens = new StringJoiner(" ");
        int end = 0;
        while (end < sql.length()) {
            if (!matcher.find() || matcher.start() != end) {
                return null;
            }
            String token = matcher.group();
            if (!Character.isWhitespace(token.charAt(0))) {
                tokens.add(token.charAt(0) == '\'' ? token : token.toUpperCase(Locale.ROOT));
            }
            end = matcher.end();
        }
        return tokens.toString();
    }
}
