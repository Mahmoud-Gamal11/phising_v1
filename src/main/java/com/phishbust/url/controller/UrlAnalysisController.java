package com.phishbust.url.controller;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.response.ApiErrorResponse;
import com.phishbust.common.response.ApiResponse;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.dto.request.UrlAnalysisRequest;
import com.phishbust.url.dto.response.UrlAnalysisResponse;
import com.phishbust.url.mapper.UrlAnalysisMapper;
import com.phishbust.url.service.UrlAnalysisService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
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
@Tag(name = "URL Analysis", description = "Endpoints for submitting and retrieving asynchronous URL phishing analyses")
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

    @PostMapping(value = "/analyze", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Submit a URL for phishing analysis",
            description = "Validates, normalizes, and SHA-256 hashes the submitted HTTP/HTTPS URL, extracts lexical "
                    + "signals, and returns: (1) HTTP 200 with a cached COMPLETED verdict or active FAILED cooldown, "
                    + "or (2) HTTP 202 Accepted with a Location polling URL when a new or reused asynchronous "
                    + "analysis is in progress (PENDING or ANALYZING)."
    )
    @ApiResponses({
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "200",
                    description = "Terminal result returned immediately (cached COMPLETED result, active FAILED cooldown, "
                            + "or FAILED/COULD_NOT_VERIFY when the background execution queue is saturated)."
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "202",
                    description = "Analysis accepted or reused (PENDING or ANALYZING). Poll the URL in the Location header.",
                    headers = @Header(
                            name = HttpHeaders.LOCATION,
                            description = "Polling endpoint URI for retrieving analysis status and final verdict",
                            schema = @Schema(type = "string", format = "uri")
                    )
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "400",
                    description = "Invalid request body, malformed URL, unsupported scheme, or URL length exceeded.",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "401",
                    description = "Authentication required (enforced in non-dev profiles).",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "415",
                    description = "Unsupported Content-Type (application/json is required).",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "429",
                    description = "Rate limit exceeded for URL submission requests.",
                    headers = @Header(
                            name = HttpHeaders.RETRY_AFTER,
                            description = "Number of seconds to wait before retrying",
                            schema = @Schema(type = "integer")
                    ),
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "500",
                    description = "Unexpected internal server error.",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            )
    })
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

    @GetMapping(value = "/analyses/{analysisId}", produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Retrieve a URL analysis status or final verdict",
            description = "Polls the status of a previously submitted URL analysis. Returns HTTP 202 Accepted while "
                    + "PENDING or ANALYZING, HTTP 200 OK once COMPLETED or FAILED (with decisionStatus, riskLevel, "
                    + "lexical signals, detection stats, and evidence summaries), or HTTP 404 Not Found if unknown."
    )
    @ApiResponses({
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "200",
                    description = "Analysis has reached a terminal state (COMPLETED or FAILED)."
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "202",
                    description = "Analysis is still in progress (PENDING or ANALYZING). Continue polling after retryAfterSeconds."
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "400",
                    description = "Invalid UUID format for analysisId.",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "401",
                    description = "Authentication required (enforced in non-dev profiles).",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "404",
                    description = "No analysis record exists for the supplied analysisId.",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "429",
                    description = "Rate limit exceeded for polling requests.",
                    headers = @Header(
                            name = HttpHeaders.RETRY_AFTER,
                            description = "Number of seconds to wait before retrying",
                            schema = @Schema(type = "integer")
                    ),
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            ),
            @io.swagger.v3.oas.annotations.responses.ApiResponse(
                    responseCode = "500",
                    description = "Unexpected internal server error.",
                    content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE,
                            schema = @Schema(implementation = ApiErrorResponse.class))
            )
    })
    public ResponseEntity<ApiResponse<UrlAnalysisResponse>> getAnalysis(
            @Parameter(description = "UUID of the analysis returned by POST /api/v1/urls/analyze", required = true)
            @PathVariable UUID analysisId
    ) {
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
