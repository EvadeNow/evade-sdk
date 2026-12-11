package recaptcha

import (
	"context"
	"net/http"

	evade "github.com/EvadeNow/evade-sdk"
)

// OutcomeReport tells the API whether the site accepted the token a solve
// gave you (or Google the gsearch session), so solves can be reviewed by
// outcome. Task is the solve's: Task for a token, "gsearch" for a session.
type OutcomeReport struct {
	Task         string  `json:"task"`
	SolveID      string  `json:"solve_id"` // Response.SolveID
	Outcome      Outcome `json:"outcome"`
	TargetStatus int     `json:"target_status,omitempty"` // the site's HTTP status, 100-599
	Note         string  `json:"note,omitempty"`          // at most 500 bytes
}

type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeBlocked Outcome = "blocked"
)

type OutcomeResponse struct {
	Success bool    `json:"success"`
	SolveID string  `json:"solve_id"`
	Outcome Outcome `json:"outcome"`
}

// ReportOutcome records r on its solve; repeated reports replace earlier
// ones. Report after the site has answered: a solve is recorded
// asynchronously, so a 404 solve_not_found shortly after Solve may clear on
// retry. A report with an empty Task is sent as Task's. Reports are not
// metered; a refusal is an *evade.APIError.
func ReportOutcome(ctx context.Context, c *evade.Client, r OutcomeReport) (*OutcomeResponse, error) {
	if r.Task == "" {
		r.Task = Task
	}
	var response OutcomeResponse
	if _, err := c.Call(ctx, http.MethodPost, "/solve/outcome", r, &response); err != nil {
		return nil, err
	}
	return &response, nil
}
