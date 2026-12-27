package com.phishbust.oracle;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import com.phishbust.url.service.UrlAnalysisService;
import com.phishbust.url.service.UrlThreatIntelligenceOrchestrator;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Opt-in integration tests executed against a REAL Oracle AI Database 26ai Free instance.
 *
 * <p>Skipped unless {@code PHISHBUST_ORACLE_IT=true}. Connection details are read exclusively from
 * {@code DB_URL}, {@code DB_USERNAME}, and {@code DB_PASSWORD} via {@code application.yml}; the
 * password is never printed.
 *
 * <p>Isolation: every row created here uses a {@code url_hash} starting with {@link #HASH_PREFIX},
 * and cleanup deletes only rows with that prefix. No DDL, clean, or drop operations are executed.
 */
@SpringBootTest
@ActiveProfiles("dev")
@EnabledIfEnvironmentVariable(named = "PHISHBUST_ORACLE_IT", matches = "true")
class OracleIntegrationTest {

    private static final String HASH_PREFIX = "itoracle";

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private UrlAnalysisRecordRepository repository;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @Autowired
    private UrlThreatIntelligenceOrchestrator orchestrator;

    @Autowired
    private UrlAnalysisService urlAnalysisService;

    @MockitoBean
    private ThreatIntelligenceProvider threatIntelligenceProvider;

    @AfterEach
    void cleanUpOnlyTestRows() {
        jdbcTemplate.update("DELETE FROM url_analysis_records WHERE url_hash LIKE ?", HASH_PREFIX + "%");
    }

    @Test
    void connectsToFreepdb1AsPhishbustSchemaUsingOjdbc() throws Exception {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData meta = connection.getMetaData();
            log("Database product: " + meta.getDatabaseProductName());
            log("Database version: " + meta.getDatabaseProductVersion().replace('\n', ' '));
            log("JDBC driver: " + meta.getDriverName() + " " + meta.getDriverVersion());
            assertThat(meta.getDatabaseProductName()).isEqualTo("Oracle");
            assertThat(meta.getDriverName()).containsIgnoringCase("Oracle JDBC");
        }

        Map<String, Object> ctx = jdbcTemplate.queryForMap("""
                SELECT SYS_CONTEXT('USERENV', 'CON_NAME')       AS con_name,
                       SYS_CONTEXT('USERENV', 'SERVICE_NAME')   AS service_name,
                       SYS_CONTEXT('USERENV', 'SESSION_USER')   AS session_user,
                       SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS current_schema
                FROM dual
                """);
        log("Session context: " + ctx);
        assertThat(String.valueOf(ctx.get("CON_NAME"))).isEqualToIgnoringCase("FREEPDB1");
        assertThat(String.valueOf(ctx.get("SESSION_USER"))).isEqualTo("PHISHBUST");
        assertThat(String.valueOf(ctx.get("CURRENT_SCHEMA"))).isEqualTo("PHISHBUST");
    }

    @Test
    void flywayAppliedV1AndCreatedExpectedTableIndexesAndColumns() {
        List<String> tables = jdbcTemplate.queryForList(
                "SELECT table_name FROM user_tables ORDER BY table_name", String.class);
        log("User tables: " + tables);
        assertThat(tables).contains("URL_ANALYSIS_RECORDS", "flyway_schema_history");

        List<Map<String, Object>> history = jdbcTemplate.queryForList(
                "SELECT \"version\", \"description\", \"type\", \"success\" FROM \"flyway_schema_history\" "
                        + "ORDER BY \"installed_rank\"");
        log("Flyway history: " + history);
        assertThat(history).anySatisfy(row -> {
            assertThat(String.valueOf(row.get("version"))).isEqualTo("1");
            assertThat(((Number) row.get("success")).intValue()).isEqualTo(1);
        });
        assertThat(history).anySatisfy(row -> {
            assertThat(String.valueOf(row.get("version"))).isEqualTo("2");
            assertThat(((Number) row.get("success")).intValue()).isEqualTo(1);
        });
        assertThat(history).anySatisfy(row -> {
            assertThat(String.valueOf(row.get("version"))).isEqualTo("3");
            assertThat(((Number) row.get("success")).intValue()).isEqualTo(1);
        });

        List<String> indexes = jdbcTemplate.queryForList(
                "SELECT index_name FROM user_indexes WHERE table_name = 'URL_ANALYSIS_RECORDS' ORDER BY index_name",
                String.class);
        log("Indexes: " + indexes);
        assertThat(indexes).contains(
                "PK_URL_ANALYSIS_RECORDS",
                "IDX_URL_ANALYSIS_RECORDS_URL_HASH",
                "IDX_URL_ANALYSIS_RECORDS_HASH_STATUS_CACHE",
                "IDX_URL_ANALYSIS_RECORDS_STATUS",
                "IDX_URL_ANALYSIS_RECORDS_VT_ANALYSIS_ID",
                "IDX_URL_ANALYSIS_RECORDS_CREATED_AT"
        );

        List<Map<String, Object>> columns = jdbcTemplate.queryForList("""
                SELECT column_name, data_type, data_length, char_length, data_precision, data_scale, nullable
                FROM user_tab_columns
                WHERE table_name = 'URL_ANALYSIS_RECORDS'
                ORDER BY column_id
                """);
        columns.forEach(c -> log("Column: " + c));
        assertThat(columns).anySatisfy(c -> {
            assertThat(c.get("COLUMN_NAME")).isEqualTo("ID");
            assertThat(c.get("DATA_TYPE")).isEqualTo("VARCHAR2");
            assertThat(((Number) c.get("CHAR_LENGTH")).intValue()).isEqualTo(36);
        });
        assertThat(columns).anySatisfy(c -> {
            assertThat(c.get("COLUMN_NAME")).isEqualTo("CREATED_AT");
            assertThat(String.valueOf(c.get("DATA_TYPE"))).isEqualTo("TIMESTAMP(6) WITH TIME ZONE");
        });
        assertThat(columns).anySatisfy(c -> {
            assertThat(c.get("COLUMN_NAME")).isEqualTo("VERDICT_POLICY_VERSION");
            assertThat(c.get("DATA_TYPE")).isEqualTo("VARCHAR2");
        });
        assertThat(columns).anySatisfy(c -> {
            assertThat(c.get("COLUMN_NAME")).isEqualTo("VERDICT_EVALUATED_AT");
            assertThat(String.valueOf(c.get("DATA_TYPE"))).isEqualTo("TIMESTAMP(6) WITH TIME ZONE");
        });
        assertThat(columns).anySatisfy(c -> {
            assertThat(c.get("COLUMN_NAME")).isEqualTo("VERSION");
            assertThat(c.get("DATA_TYPE")).isEqualTo("NUMBER");
        });

        List<String> constraints = jdbcTemplate.queryForList(
                "SELECT constraint_name FROM user_constraints WHERE table_name = 'URL_ANALYSIS_RECORDS' "
                        + "AND constraint_type IN ('P', 'C') ORDER BY constraint_name",
                String.class);
        log("Constraints: " + constraints);
        assertThat(constraints).contains("PK_URL_ANALYSIS_RECORDS", "CHK_URL_ANALYSIS_RECORDS_COUNTS_NON_NEGATIVE");
    }

    @Test
    void insertsRetrievesUpdatesAndDeletesWithUuidEnumAndTimestampFidelity() {
        String hash = newHash();
        Instant analyzedAt = Instant.now().truncatedTo(ChronoUnit.MICROS);

        UrlAnalysisRecord record = new UrlAnalysisRecord(
                "https://crud.oracle-it.test/path?x=1",
                "https://crud.oracle-it.test/path?x=1",
                hash,
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );
        record.setVirusTotalAnalysisId("vt-oracle-it-" + hash.substring(8, 20));
        UrlAnalysisRecord saved = repository.saveAndFlush(record);
        UUID id = saved.getId();
        assertThat(id).isNotNull();

        String rawId = jdbcTemplate.queryForObject(
                "SELECT id FROM url_analysis_records WHERE url_hash = ?", String.class, hash);
        log("Raw stored UUID string: " + rawId);
        assertThat(rawId).isEqualTo(id.toString());

        UrlAnalysisRecord loaded = repository.findById(id).orElseThrow();
        assertThat(loaded.getAnalysisStatus()).isEqualTo(AnalysisStatus.PENDING);
        assertThat(loaded.getAnalysisSource()).isEqualTo(AnalysisSource.VIRUSTOTAL);
        assertThat(loaded.getCreatedAt()).isCloseTo(saved.getCreatedAt(), within(1, ChronoUnit.MILLIS));

        loaded.setAnalysisStatus(AnalysisStatus.COMPLETED);
        loaded.applyDetectionStats(new DetectionStats(2, 1, 60, 10, 0, 73));
        loaded.setAnalyzedAt(analyzedAt);
        loaded.setCacheExpiresAt(analyzedAt.plus(24, ChronoUnit.HOURS));
        repository.saveAndFlush(loaded);

        UrlAnalysisRecord updated = repository.findById(id).orElseThrow();
        assertThat(updated.getAnalysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(updated.getDetectionStats().maliciousCount()).isEqualTo(2);
        assertThat(updated.getDetectionStats().totalEngines()).isEqualTo(73);
        assertThat(updated.getAnalyzedAt()).isEqualTo(analyzedAt);
        assertThat(updated.getDecisionStatus()).isNull();

        String storedStatus = jdbcTemplate.queryForObject(
                "SELECT analysis_status FROM url_analysis_records WHERE id = ?", String.class, id.toString());
        assertThat(storedStatus).isEqualTo("COMPLETED");

        assertThat(repository.findByVirusTotalAnalysisId(record.getVirusTotalAnalysisId())).isPresent();

        repository.deleteById(id);
        assertThat(repository.existsById(id)).isFalse();
    }

    @Test
    void completedCacheExcludesFailedRecordsAndPendingLookupWorks() {
        String hash = newHash();
        Instant now = Instant.now();

        UrlAnalysisRecord failed = new UrlAnalysisRecord(
                "https://cache.oracle-it.test", "https://cache.oracle-it.test",
                hash, AnalysisStatus.FAILED, AnalysisSource.VIRUSTOTAL);
        failed.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        failed.setRiskLevel(RiskLevel.UNKNOWN);
        failed.setCacheExpiresAt(now.plus(15, ChronoUnit.MINUTES));
        repository.saveAndFlush(failed);

        assertThat(orchestrator.findActiveCompletedCache(hash)).isEmpty();
        Optional<UrlAnalysisRecord> failedCooldown = orchestrator.findActiveFailedRecord(hash);
        assertThat(failedCooldown).isPresent();
        assertThat(failedCooldown.get().getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);

        UrlAnalysisRecord completed = new UrlAnalysisRecord(
                "https://cache.oracle-it.test", "https://cache.oracle-it.test",
                hash, AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL);
        completed.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));
        completed.setAnalyzedAt(now);
        completed.setCacheExpiresAt(now.plus(24, ChronoUnit.HOURS));
        repository.saveAndFlush(completed);

        Optional<UrlAnalysisRecord> completedCache = orchestrator.findActiveCompletedCache(hash);
        assertThat(completedCache).isPresent();
        assertThat(completedCache.get().getAnalysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(completedCache.get().getId()).isEqualTo(completed.getId());

        String pendingHash = newHash();
        UrlAnalysisRecord pending = new UrlAnalysisRecord(
                "https://pending.oracle-it.test", "https://pending.oracle-it.test",
                pendingHash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL);
        pending.setVirusTotalAnalysisId("vt-pending-" + pendingHash.substring(8, 20));
        repository.saveAndFlush(pending);

        Optional<UrlAnalysisRecord> latest = repository.findFirstByUrlHashOrderByCreatedAtDesc(pendingHash);
        assertThat(latest).isPresent();
        assertThat(latest.get().getAnalysisStatus()).isEqualTo(AnalysisStatus.PENDING);
    }

    @Test
    void orchestratorReusesActivePendingRecordAndPersistsProviderFailureAsCouldNotVerify() {
        String hash = newHash();
        UrlAnalysisRecord active = new UrlAnalysisRecord(
                "https://reuse.oracle-it.test", "https://reuse.oracle-it.test",
                hash, AnalysisStatus.ANALYZING, AnalysisSource.VIRUSTOTAL);
        active.setVirusTotalAnalysisId("vt-reuse-" + hash.substring(8, 20));
        repository.saveAndFlush(active);

        UrlAnalysisRecord reused = orchestrator.submitOrReuseAnalysis(new UrlAnalysisRecord(
                "https://reuse.oracle-it.test", "https://reuse.oracle-it.test",
                hash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL));
        assertThat(reused.getId()).isEqualTo(active.getId());
        verify(threatIntelligenceProvider, never()).submitUrl(anyString());

        String failHash = newHash();
        when(threatIntelligenceProvider.submitUrl("https://fail.oracle-it.test")).thenThrow(
                new ThreatIntelligenceException(
                        AnalysisSource.VIRUSTOTAL,
                        ThreatIntelligenceErrorCode.RATE_LIMITED,
                        "Threat intelligence provider rate limit exceeded."
                ));

        assertThatThrownBy(() -> orchestrator.submitOrReuseAnalysis(new UrlAnalysisRecord(
                "https://fail.oracle-it.test", "https://fail.oracle-it.test",
                failHash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL)))
                .isInstanceOf(ThreatIntelligenceException.class);

        UrlAnalysisRecord persistedFailure = repository.findFirstByUrlHashOrderByCreatedAtDesc(failHash).orElseThrow();
        assertThat(persistedFailure.getAnalysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(persistedFailure.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(persistedFailure.getRiskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(persistedFailure.getCacheExpiresAt()).isNotNull();
    }

    @Test
    void commitsSuccessfulTransactionAndRollsBackFailedTransaction() {
        String commitHash = newHash();
        transactionTemplate.executeWithoutResult(status -> repository.saveAndFlush(new UrlAnalysisRecord(
                "https://commit.oracle-it.test", "https://commit.oracle-it.test",
                commitHash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL)));

        Integer committed = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM url_analysis_records WHERE url_hash = ?", Integer.class, commitHash);
        assertThat(committed).isEqualTo(1);

        String rollbackHash = newHash();
        assertThatThrownBy(() -> transactionTemplate.executeWithoutResult(status -> {
            repository.saveAndFlush(new UrlAnalysisRecord(
                    "https://rollback.oracle-it.test", "https://rollback.oracle-it.test",
                    rollbackHash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL));
            Integer visibleInsideTx = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM url_analysis_records WHERE url_hash = ?", Integer.class, rollbackHash);
            assertThat(visibleInsideTx).isEqualTo(1);
            throw new IllegalStateException("Controlled failure to trigger rollback");
        })).isInstanceOf(IllegalStateException.class);

        Integer afterRollback = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM url_analysis_records WHERE url_hash = ?", Integer.class, rollbackHash);
        assertThat(afterRollback).isZero();

        assertThatThrownBy(() -> transactionTemplate.executeWithoutResult(status ->
                jdbcTemplate.update("""
                        INSERT INTO url_analysis_records
                            (id, original_url, normalized_url, url_hash, analysis_status, analysis_source,
                             malicious_count)
                        VALUES (?, 'https://check.oracle-it.test', 'https://check.oracle-it.test', ?,
                                'PENDING', 'VIRUSTOTAL', -1)
                        """, UUID.randomUUID().toString(), rollbackHash)))
                .hasMessageContaining("CHK_URL_ANALYSIS_RECORDS_COUNTS_NON_NEGATIVE");
        Integer afterConstraintFailure = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM url_analysis_records WHERE url_hash = ?", Integer.class, rollbackHash);
        assertThat(afterConstraintFailure).isZero();
    }

    @Test
    void urlAnalysisServicePersistsRefreshesAndServesCompletedCacheOnRealOracle() throws Exception {
            String host = "phase3-" + UUID.randomUUID() + ".oracle-it.test";
            String uniqueUrl = "https://" + host + "/login?ref=1";
            String sameNormalizedDifferentCaseUrl = "HTTPS://" + host.toUpperCase() + ":443/login?ref=1";
            String vtId = "vt-p3-oracle-" + UUID.randomUUID().toString().substring(0, 8);
            UUID createdId = null;
            try {
                when(threatIntelligenceProvider.submitUrl(uniqueUrl)).thenReturn(
                        new ThreatIntelligenceSubmission(
                                AnalysisSource.VIRUSTOTAL, vtId, AnalysisStatus.PENDING, Instant.now()
                        )
                );
                when(threatIntelligenceProvider.getAnalysis(vtId)).thenReturn(
                        new ThreatIntelligenceResult(
                                AnalysisSource.VIRUSTOTAL,
                                vtId,
                                AnalysisStatus.COMPLETED,
                                new DetectionStats(2, 0, 68, 4, 0, 74),
                                Instant.now().truncatedTo(ChronoUnit.MICROS)
                        )
                );

                UrlAnalysisResult submitted = urlAnalysisService.analyzeUrl(uniqueUrl);
                createdId = submitted.id();
                assertThat(submitted.analysisStatus()).isEqualTo(AnalysisStatus.PENDING);
                assertThat(submitted.resolution()).isEqualTo(AnalysisResolution.NEW_ANALYSIS);

                // Await background worker submission + GET refresh to COMPLETED on real Oracle
                UrlAnalysisResult retrieved = null;
                long deadline = System.currentTimeMillis() + 5_000L;
                while (System.currentTimeMillis() < deadline) {
                    UrlAnalysisResult candidateResult = urlAnalysisService.getAnalysisById(createdId);
                    if (candidateResult.analysisStatus() == AnalysisStatus.COMPLETED) {
                        retrieved = candidateResult;
                        break;
                    }
                    Thread.sleep(50);
                }
                assertThat(retrieved).isNotNull();
                assertThat(retrieved.analysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
                assertThat(retrieved.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
                assertThat(retrieved.riskLevel()).isEqualTo(RiskLevel.HIGH);
                assertThat(retrieved.verdictPolicyVersion()).isEqualTo("v2-multi-signal");
                assertThat(retrieved.verdictEvaluatedAt()).isNotNull();
                assertThat(retrieved.detectionStats().maliciousCount()).isEqualTo(2);

                UrlAnalysisResult cached = urlAnalysisService.analyzeUrl(sameNormalizedDifferentCaseUrl);
                assertThat(cached.id()).isEqualTo(createdId);
                assertThat(cached.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
                assertThat(cached.verdictPolicyVersion()).isEqualTo("v2-multi-signal");

                // Simulate legacy policy version row and verify reevaluation updates version without changing analyzedAt
                UrlAnalysisRecord persisted = repository.findById(createdId).orElseThrow();
                Instant originalAnalyzedAt = persisted.getAnalyzedAt();
                persisted.setVerdictPolicyVersion("v1-conservative");
                repository.saveAndFlush(persisted);

                UrlAnalysisResult reevaluated = urlAnalysisService.analyzeUrl(uniqueUrl);
                assertThat(reevaluated.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
                assertThat(reevaluated.verdictPolicyVersion()).isEqualTo("v2-multi-signal");
                UrlAnalysisRecord afterReeval = repository.findById(createdId).orElseThrow();
                assertThat(afterReeval.getVerdictPolicyVersion()).isEqualTo("v2-multi-signal");
                assertThat(afterReeval.getAnalyzedAt()).isCloseTo(originalAnalyzedAt, within(1, ChronoUnit.MILLIS));
            } finally {
                if (createdId != null) {
                    repository.deleteById(createdId);
                }
            }
    }

    private static String newHash() {
        String hex = (UUID.randomUUID().toString() + UUID.randomUUID()).replace("-", "");
        return (HASH_PREFIX + hex).substring(0, 64);
    }

    private static void log(String message) {
        System.out.println("[ORACLE-IT] " + message);
    }
}
