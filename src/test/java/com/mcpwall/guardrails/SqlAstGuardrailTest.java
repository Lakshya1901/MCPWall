package com.mcpwall.guardrails;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class SqlAstGuardrailTest {
    private final SqlAstGuardrail guard = new SqlAstGuardrail(5);

    @Test
    void acceptsAndCanonicalizesBoundedSelects() {
        assertEquals("SELECT id, name FROM items LIMIT 5", guard.inspect(" select id,name from items limit 5; ").sql());
        assertEquals("SELECT 1 LIMIT 0", guard.inspect("SELECT 1 LIMIT 0").sql());
        assertEquals("SELECT * FROM archive.items LIMIT 1", guard.inspect("SELECT * FROM archive.items LIMIT 1").sql());
    }

    @Test
    void acceptsSimplePredicatesAndOrdering() {
        assertEquals("SELECT id FROM users WHERE active = 1 ORDER BY id LIMIT 5",
                guard.inspect("select id from users where active=1 order by id limit 5").sql());
        String filtered = "SELECT id FROM users WHERE name = 'O''Neil; Jr.' AND active >= 1 ORDER BY id DESC LIMIT 5";
        assertEquals(filtered, guard.inspect(filtered).sql());
        String nullCheck = "SELECT id FROM users WHERE deleted_at IS NULL OR active <> 1 ORDER BY id ASC LIMIT 5";
        assertEquals(nullCheck, guard.inspect(nullCheck).sql());
    }

    @Test
    void requiresAnOuterLiteralLimitWithinTheRowBudget() {
        assertEquals("SQL_LIMIT_REQUIRED", guard.inspect("SELECT id FROM items").reason());
        assertEquals("SQL_LIMIT_EXCEEDED", guard.inspect("SELECT id FROM items LIMIT 6").reason());
        assertNull(guard.inspect("SELECT id FROM items LIMIT 9999999999999999999999999999999999").sql());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "DROP TABLE items", "DELETE FROM items", "UPDATE items SET id = 1",
            "INSERT INTO items VALUES (1)", "ALTER TABLE items ADD flag INT", "TRUNCATE TABLE items",
            "SELECT id FROM items LIMIT 1; SELECT id FROM items LIMIT 1",
            "SELECT id INTO items_copy FROM items LIMIT 1", "SELECT DISTINCT id FROM items LIMIT 1",
            "SELECT id FROM items FOR UPDATE LIMIT 1", "SELECT id FROM items LIMIT 1 FOR UPDATE",
            "SELECT id FROM items LIMIT 1 OFFSET 3", "SELECT id FROM items LIMIT ALL",
            "SELECT id FROM items LIMIT 1, 2", "SELECT id FROM items LIMIT ?",
            "SELECT id FROM items LIMIT -1", "SELECT count(id) FROM items LIMIT 1",
            "SELECT id FROM items WHERE id = 1 + 2 LIMIT 1",
            "SELECT id FROM items WHERE id = 1 OR 1 = 1 LIMIT 1",
            "SELECT id FROM items ORDER BY 1 LIMIT 1",
            "SELECT id FROM items ORDER BY id NULLS LAST LIMIT 1",
            "SELECT id FROM (SELECT id FROM items LIMIT 1)",
            "WITH selected AS (SELECT id FROM items) SELECT id FROM selected LIMIT 1",
            "SELECT id FROM items UNION SELECT id FROM archive LIMIT 1",
            "SELECT id FROM items /* comment */ LIMIT 1",
            "SELECT id FROM items JOIN archive ON items.id = archive.id LIMIT 1"
    })
    void rejectsStatementsOutsideTheSupportedSubset(String sql) {
        assertNull(guard.inspect(sql).sql(), sql);
    }
}
