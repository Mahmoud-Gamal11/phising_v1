package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.phishbust.common.enums.AnalysisStatus;
import org.junit.jupiter.api.Test;

class AnalysisStateMachineTest {

    private final AnalysisStateMachine stateMachine = new AnalysisStateMachine();

    @Test
    void allowsValidLifecycleTransitions() {
        assertThat(stateMachine.isValidTransition(AnalysisStatus.PENDING, AnalysisStatus.ANALYZING)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.PENDING, AnalysisStatus.COMPLETED)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.PENDING, AnalysisStatus.FAILED)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.ANALYZING, AnalysisStatus.ANALYZING)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.ANALYZING, AnalysisStatus.COMPLETED)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.ANALYZING, AnalysisStatus.FAILED)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.COMPLETED, AnalysisStatus.COMPLETED)).isTrue();
        assertThat(stateMachine.isValidTransition(AnalysisStatus.FAILED, AnalysisStatus.FAILED)).isTrue();
    }

    @Test
    void rejectsInvalidTransitionsFromTerminalStates() {
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.COMPLETED, AnalysisStatus.PENDING))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.COMPLETED, AnalysisStatus.ANALYZING))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.COMPLETED, AnalysisStatus.FAILED))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.FAILED, AnalysisStatus.PENDING))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.FAILED, AnalysisStatus.ANALYZING))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.FAILED, AnalysisStatus.COMPLETED))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> stateMachine.validateTransition(AnalysisStatus.ANALYZING, AnalysisStatus.PENDING))
                .isInstanceOf(IllegalStateException.class);
    }
}
