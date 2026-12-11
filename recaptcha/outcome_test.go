package recaptcha_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	evade "github.com/EvadeNow/evade-sdk"
	"github.com/EvadeNow/evade-sdk/recaptcha"
)

func fullOutcomeReport() recaptcha.OutcomeReport {
	return recaptcha.OutcomeReport{
		Task:         "gsearch",
		SolveID:      "0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f",
		Outcome:      recaptcha.OutcomeBlocked,
		TargetStatus: 429,
		Note:         "sorry page",
	}
}

func TestOutcomeReportMatchesGolden(t *testing.T) {
	for _, test := range []struct {
		name   string
		report recaptcha.OutcomeReport
		want   string
	}{
		{"full", fullOutcomeReport(), `{"task":"gsearch","solve_id":"0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f","outcome":"blocked","target_status":429,"note":"sorry page"}`},
		{"minimal", recaptcha.OutcomeReport{Task: recaptcha.Task, SolveID: "0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f", Outcome: recaptcha.OutcomeSuccess},
			`{"task":"recaptcha","solve_id":"0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f","outcome":"success"}`},
	} {
		if got, want := encode(t, test.report), []byte(test.want); !bytes.Equal(got, want) {
			t.Fatalf("%s: outcome report\n got %s\nwant %s", test.name, got, want)
		}
	}
}

const goldenOutcomeResponse = `{"success":true,"solve_id":"0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f","outcome":"blocked"}`

func wantOutcomeResponse() recaptcha.OutcomeResponse {
	return recaptcha.OutcomeResponse{Success: true, SolveID: "0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f", Outcome: recaptcha.OutcomeBlocked}
}

func TestOutcomeResponseGoldenDecodesEveryField(t *testing.T) {
	var got recaptcha.OutcomeResponse
	if err := json.Unmarshal([]byte(goldenOutcomeResponse), &got); err != nil {
		t.Fatal(err)
	}
	if want := wantOutcomeResponse(); !reflect.DeepEqual(got, want) {
		t.Fatalf("outcome response\n got %+v\nwant %+v", got, want)
	}
}

// A report without a Task is sent as a recaptcha solve's; one naming
// gsearch is sent as written.
func TestReportOutcomeSendsTheTask(t *testing.T) {
	for _, test := range []struct {
		report recaptcha.OutcomeReport
		want   string
	}{
		{recaptcha.OutcomeReport{SolveID: "0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f", Outcome: recaptcha.OutcomeSuccess, TargetStatus: 200},
			`{"task":"recaptcha","solve_id":"0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f","outcome":"success","target_status":200}`},
		{fullOutcomeReport(), `{"task":"gsearch","solve_id":"0199e2a4-5b1c-7d3e-8f40-1a2b3c4d5e6f","outcome":"blocked","target_status":429,"note":"sorry page"}`},
	} {
		client, line, sent := server(t, http.StatusAccepted, nil, []byte(goldenOutcomeResponse))
		got, err := recaptcha.ReportOutcome(context.Background(), client, test.report)
		if err != nil {
			t.Fatalf("ReportOutcome: %v", err)
		}
		if *line != "POST /solve/outcome" || string(*sent) != test.want {
			t.Fatalf("sent %s %s, want POST /solve/outcome %s", *line, *sent, test.want)
		}
		if want := wantOutcomeResponse(); got == nil || !reflect.DeepEqual(*got, want) {
			t.Fatalf("response = %+v", got)
		}
	}
}

func TestReportOutcomeRefusalIsTheAPIError(t *testing.T) {
	client, _, _ := server(t, http.StatusNotFound, nil, []byte(`{"success":false,"error":{"code":"solve_not_found","message":"no solve with this solve_id is recorded for this API key"}}`))
	got, err := recaptcha.ReportOutcome(context.Background(), client, fullOutcomeReport())
	var api *evade.APIError
	if got != nil || !errors.As(err, &api) || api.Status != http.StatusNotFound || api.Code != evade.CodeSolveNotFound {
		t.Fatalf("got %+v, err %v", got, err)
	}
}
