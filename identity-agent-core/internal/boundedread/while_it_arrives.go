package boundedread

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// ErrStoppedArriving is returned for an answer of which nothing arrived for as
// long as a client gives a whole request.
var ErrStoppedArriving = errors.New("nothing more of the answer arrived in time")

// WhileItArrives is client for an answer that may be long: a request may take
// up to within (0 for as long as its context has), for as long as some of the
// answer keeps arriving. One of which nothing arrives for client.Timeout, before
// it begins or part way, is given up with ErrStoppedArriving, so that a lost
// answer leaves time to ask again.
func WhileItArrives(client *http.Client, within time.Duration) *http.Client {
	c := *client
	c.Timeout = within
	if client.Timeout > 0 {
		next := client.Transport
		if next == nil {
			next = http.DefaultTransport
		}
		c.Transport = whileItArrives{next: next, patience: client.Timeout}
	}
	return &c
}

type whileItArrives struct {
	next     http.RoundTripper
	patience time.Duration
}

func (w whileItArrives) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, giveUp := context.WithCancelCause(req.Context())
	waiting := time.AfterFunc(w.patience, func() { giveUp(ErrStoppedArriving) })
	resp, err := w.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		waiting.Stop()
		err = whyOf(ctx, err)
		giveUp(nil)
		return nil, err
	}
	waiting.Reset(w.patience)
	resp.Body = &arrivingBody{ReadCloser: resp.Body, ctx: ctx, giveUp: giveUp, waiting: waiting, patience: w.patience}
	return resp, nil
}

type arrivingBody struct {
	io.ReadCloser
	ctx      context.Context
	giveUp   context.CancelCauseFunc
	waiting  *time.Timer
	patience time.Duration
}

func (b *arrivingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.waiting.Reset(b.patience)
	}
	if err != nil && err != io.EOF {
		err = whyOf(b.ctx, err)
	}
	return n, err
}

func (b *arrivingBody) Close() error {
	b.waiting.Stop()
	err := b.ReadCloser.Close()
	b.giveUp(nil)
	return err
}

// whyOf is ErrStoppedArriving where that is why ctx ended, and err otherwise.
func whyOf(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), ErrStoppedArriving) {
		return ErrStoppedArriving
	}
	return err
}
