package controllers

import (
	"errors"

	stsv1 "github.com/nais/sts-operator/api/nais.io/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const messageSynchronized = "Registration and ConfigMap reconciled"

// syncError is a synchronization failure with the message shown in the Ready condition.
type syncError struct {
	message string
	err     error
}

func (e *syncError) Error() string { return e.err.Error() }

func (e *syncError) Unwrap() error { return e.err }

// setReadyCondition sets and returns the client's Ready condition for the
// synchronization result syncErr.
func setReadyCondition(oauthClient *stsv1.OAuthClient, syncErr error) metav1.Condition {
	condition := metav1.Condition{
		Type:               stsv1.ConditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             stsv1.ReasonSucceeded,
		Message:            messageSynchronized,
		ObservedGeneration: oauthClient.GetGeneration(),
	}
	if syncErr != nil {
		condition.Status = metav1.ConditionFalse
		condition.Reason = stsv1.ReasonFailed
		condition.Message = "Synchronization failed"
		if se, ok := errors.AsType[*syncError](syncErr); ok {
			condition.Message = se.message
		}
	}
	meta.SetStatusCondition(&oauthClient.Status.Conditions, condition)
	return condition
}
