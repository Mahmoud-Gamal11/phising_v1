package com.phishbust.url.controller;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.response.ApiResponse;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.dto.request.UrlAnalysisRequest;
import com.phishbust.url.dto.response.UrlAnalysisResponse;
import com.phishbust.url.mapper.UrlAnalysisMapper;
import com.phishbust.url.service.UrlAnalysisService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

/**
 * REST controller exposing asynchronous URL phishing analysis and status retrieval endpoints.
 */
@RestController
@RequestMapping("/api/v1/urls")
@Tag(name = "URL Analysis", description = "Endpoints for submitting and retrieving URL phishing analyses")
public class UrlAnalysisController {

    private final UrlAnalysisService urlAnalysisService;
    private final UrlAnalysisMapper urlAnalysisMapper;

    public UrlAnalysisController(
            UrlAnalysisService urlAnalysisService,
            UrlAnalysisMapper urlAnalysisMapper
    ) {
        this.urlAnalysisService = urlAnalysisService;
        this.urlAnalysisMapper = urlAnalysisMapper;
    }

    @PostMapping("/analyze")
    @Operation(
            summary = "Submit a URL for analysis",
            description = "Validates, normalizes, and hashes the URL, returning a cached result (200), "
                    + "an accepted asynchronous analysis handle (202), or a failed/cooldown status (200)."
    )
    public ResponseEntity<ApiResponse<UrlAnalysisResponse>> analyzeUrl(
            @Valid @RequestBody UrlAnalysisRequest request
    ) {
        UrlAnalysisResult result = urlAnalysisService.analyzeUrl(request.url());
        UrlAnalysisResponse payload = urlAnalysisMapper.toResponse(result);

        if (isInProgress(result.analysisStatus())) {
            URI location = ServletUriComponentsBuilder.fromCurrentContextPath()
                    .path("/api/v1/urls/analyses/{analysisId}")
                    .buildAndExpand(result.id())
                    .toUri();
            return ResponseEntity.accepted()
                    .location(location)
                    .body(ApiResponse.ok(payload, "URL analysis is in progress."));
        }

        return ResponseEntity.ok(ApiResponse.ok(payload));
    }

    @GetMapping("/analyses/{analysisId}")
    @Operation(
            summary = "Retrieve a URL analysis status or result",
            description = "Returns 202 Accepted if the analysis is still in progress, 200 OK once completed "
                    + "or failed, and 404 Not Found if the analysis ID does not exist."
    )
    public ResponseEntity<ApiResponse<UrlAnalysisResponse>> getAnalysis(@PathVariable UUID analysisId) {
        UrlAnalysisResult result = urlAnalysisService.getAnalysisById(analysisId);
        UrlAnalysisResponse payload = urlAnalysisMapper.toResponse(result);

        if (isInProgress(result.analysisStatus())) {
            return ResponseEntity.status(HttpStatus.ACCEPTED)
                    .body(ApiResponse.ok(payload, "URL analysis is in progress."));
        }

        return ResponseEntity.ok(ApiResponse.ok(payload));
    }

    private boolean isInProgress(AnalysisStatus status) {
        return status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING;
    }
}
