package com.phishbust.url.domain.entity;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.model.DetectionStats;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Persistent record of a URL analysis request, its lifecycle state, detection statistics,
 * and cache validity window.
 */
@Entity
@Table(
        name = "url_analysis_records",
        indexes = {
                @Index(name = "idx_url_analysis_records_url_hash", columnList = "url_hash"),
                @Index(name = "idx_url_analysis_records_hash_status_cache", columnList = "url_hash, analysis_status, cache_expires_at"),
                @Index(name = "idx_url_analysis_records_status", columnList = "analysis_status"),
                @Index(name = "idx_url_analysis_records_vt_analysis_id", columnList = "virustotal_analysis_id"),
                @Index(name = "idx_url_analysis_records_created_at", columnList = "created_at")
        }
)
public class UrlAnalysisRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(name = "id", nullable = false, updatable = false, length = 36)
    private UUID id;

    @Column(name = "original_url", nullable = false, length = 2048)
    private String originalUrl;

    @Column(name = "normalized_url", nullable = false, length = 2048)
    private String normalizedUrl;

    @Column(name = "url_hash", nullable = false, length = 64)
    private String urlHash;

    @Column(name = "virustotal_analysis_id", length = 255)
    private String virusTotalAnalysisId;

    @Enumerated(EnumType.STRING)
    @Column(name = "analysis_status", nullable = false, length = 32)
    private AnalysisStatus analysisStatus;

    @Enumerated(EnumType.STRING)
    @Column(name = "decision_status", length = 32)
    private DecisionStatus decisionStatus;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", length = 32)
    private RiskLevel riskLevel;

    @Column(name = "malicious_count", nullable = false)
    private int maliciousCount;

    @Column(name = "suspicious_count", nullable = false)
    private int suspiciousCount;

    @Column(name = "harmless_count", nullable = false)
    private int harmlessCount;

    @Column(name = "undetected_count", nullable = false)
    private int undetectedCount;

    @Column(name = "timeout_count", nullable = false)
    private int timeoutCount;

    @Column(name = "total_engines", nullable = false)
    private int totalEngines;

    @Enumerated(EnumType.STRING)
    @Column(name = "analysis_source", nullable = false, length = 32)
    private AnalysisSource analysisSource;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "analyzed_at")
    private Instant analyzedAt;

    @Column(name = "cache_expires_at")
    private Instant cacheExpiresAt;

    @Column(name = "verdict_policy_version", length = 64)
    private String verdictPolicyVersion;

    @Column(name = "verdict_evaluated_at")
    private Instant verdictEvaluatedAt;

    @Column(name = "verdict_summary", length = 512)
    private String verdictSummary;

    @Version
    @Column(name = "version", nullable = false)
    private int version;

    protected UrlAnalysisRecord() {
        // Required by JPA
    }

    public UrlAnalysisRecord(
            String originalUrl,
            String normalizedUrl,
            String urlHash,
            AnalysisStatus analysisStatus,
            AnalysisSource analysisSource
    ) {
        this.originalUrl = Objects.requireNonNull(originalUrl, "originalUrl must not be null");
        this.normalizedUrl = Objects.requireNonNull(normalizedUrl, "normalizedUrl must not be null");
        this.urlHash = Objects.requireNonNull(urlHash, "urlHash must not be null");
        this.analysisStatus = Objects.requireNonNull(analysisStatus, "analysisStatus must not be null");
        this.analysisSource = Objects.requireNonNull(analysisSource, "analysisSource must not be null");
    }

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        if (this.createdAt == null) {
            this.createdAt = now;
        }
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public DetectionStats getDetectionStats() {
        return new DetectionStats(
                maliciousCount,
                suspiciousCount,
                harmlessCount,
                undetectedCount,
                timeoutCount,
                totalEngines
        );
    }

    public void applyDetectionStats(DetectionStats stats) {
        DetectionStats safeStats = stats == null ? DetectionStats.empty() : stats;
        this.maliciousCount = safeStats.maliciousCount();
        this.suspiciousCount = safeStats.suspiciousCount();
        this.harmlessCount = safeStats.harmlessCount();
        this.undetectedCount = safeStats.undetectedCount();
        this.timeoutCount = safeStats.timeoutCount();
        this.totalEngines = safeStats.totalEngines();
    }

    public UUID getId() {
        return id;
    }

    public String getOriginalUrl() {
        return originalUrl;
    }

    public String getNormalizedUrl() {
        return normalizedUrl;
    }

    public String getUrlHash() {
        return urlHash;
    }

    public String getVirusTotalAnalysisId() {
        return virusTotalAnalysisId;
    }

    public void setVirusTotalAnalysisId(String virusTotalAnalysisId) {
        this.virusTotalAnalysisId = virusTotalAnalysisId;
    }

    public AnalysisStatus getAnalysisStatus() {
        return analysisStatus;
    }

    public void setAnalysisStatus(AnalysisStatus analysisStatus) {
        this.analysisStatus = Objects.requireNonNull(analysisStatus, "analysisStatus must not be null");
    }

    public DecisionStatus getDecisionStatus() {
        return decisionStatus;
    }

    public void setDecisionStatus(DecisionStatus decisionStatus) {
        this.decisionStatus = decisionStatus;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(RiskLevel riskLevel) {
        this.riskLevel = riskLevel;
    }

    public int getMaliciousCount() {
        return maliciousCount;
    }

    public int getSuspiciousCount() {
        return suspiciousCount;
    }

    public int getHarmlessCount() {
        return harmlessCount;
    }

    public int getUndetectedCount() {
        return undetectedCount;
    }

    public int getTimeoutCount() {
        return timeoutCount;
    }

    public int getTotalEngines() {
        return totalEngines;
    }

    public AnalysisSource getAnalysisSource() {
        return analysisSource;
    }

    public void setAnalysisSource(AnalysisSource analysisSource) {
        this.analysisSource = Objects.requireNonNull(analysisSource, "analysisSource must not be null");
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public Instant getAnalyzedAt() {
        return analyzedAt;
    }

    public void setAnalyzedAt(Instant analyzedAt) {
        this.analyzedAt = analyzedAt;
    }

    public Instant getCacheExpiresAt() {
        return cacheExpiresAt;
    }

    public void setCacheExpiresAt(Instant cacheExpiresAt) {
        this.cacheExpiresAt = cacheExpiresAt;
    }

    public String getVerdictPolicyVersion() {
        return verdictPolicyVersion;
    }

    public void setVerdictPolicyVersion(String verdictPolicyVersion) {
        this.verdictPolicyVersion = verdictPolicyVersion;
    }

    public Instant getVerdictEvaluatedAt() {
        return verdictEvaluatedAt;
    }

    public void setVerdictEvaluatedAt(Instant verdictEvaluatedAt) {
        this.verdictEvaluatedAt = verdictEvaluatedAt;
    }

    public String getVerdictSummary() {
        return verdictSummary;
    }

    public void setVerdictSummary(String verdictSummary) {
        this.verdictSummary = verdictSummary;
    }

    public int getVersion() {
        return version;
    }
}
