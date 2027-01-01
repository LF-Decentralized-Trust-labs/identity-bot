package server

import (
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type AgentEvent struct {
	Type      string                 `json:"type"`
	Timestamp string                 `json:"timestamp"`
	Payload   map[string]interface{} `json:"payload"`
}

type wsClient struct {
	conn *websocket.Conn
	send chan AgentEvent
	// ask has the client's standing asked again without waiting for an event.
	ask chan struct{}
	// ended says why whoever opened this stream may no longer listen, or nil.
	ended func() error
}

type EventHub struct {
	clients    map[*wsClient]bool
	register   chan *wsClient
	unregister chan *wsClient
	broadcast  chan AgentEvent
	// kept is what add-ons keep open (Host.KeepOpen), asked again with the streams.
	kept map[*KeptOpen]struct{}
	mu   sync.RWMutex
}

func NewEventHub() *EventHub {
	return &EventHub{
		clients:    make(map[*wsClient]bool),
		register:   make(chan *wsClient),
		unregister: make(chan *wsClient),
		broadcast:  make(chan AgentEvent, 64),
	}
}

func (h *EventHub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			count := len(h.clients)
			h.mu.Unlock()
			// Asked once now: a removal between the gate and here found no
			// stream to ask about.
			client.askAgain()
			log.Printf("[event-hub] Client connected (total: %d)", count)

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
			}
			count := len(h.clients)
			h.mu.Unlock()
			log.Printf("[event-hub] Client disconnected (total: %d)", count)

		case event := <-h.broadcast:
			h.mu.RLock()
			for client := range h.clients {
				select {
				case client.send <- event:
				default:
					go func(c *wsClient) {
						h.unregister <- c
					}(client)
				}
			}
			h.mu.RUnlock()
		}
	}
}

func (h *EventHub) Broadcast(event AgentEvent) {
	// Nobody listening is not a failure.
	//
	// Every caller here treats broadcasting as incidental to the work it just
	// did — a credential was stored, a request was recorded — and none of them
	// check. So an agent assembled without a hub, which is every test and any
	// embedding that does not want a websocket, would crash inside whatever it
	// had just successfully done. The event is the notification, not the work.
	if h == nil || h.broadcast == nil {
		return
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	h.broadcast <- event
}

// AskAgain has every stream's opener checked now, and those that no longer
// stand closed, and tells whoever keeps something else open to ask too. It
// waits for none of them.
func (h *EventHub) AskAgain() {
	if h == nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		client.askAgain()
	}
	for k := range h.kept {
		k.askAgain()
	}
}

func (c *wsClient) askAgain() {
	select {
	case c.ask <- struct{}{}:
	default: // already asked, and not yet looked at
	}
}

// streamsArePingedEvery is how often a stream is pinged, which is also the
// longest one that is idle goes on once its opener may no longer listen.
var streamsArePingedEvery = settingOf(30 * time.Second)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

func (s *CoreServer) handleWebSocketEvents(w http.ResponseWriter, r *http.Request) {
	who, err := s.whoOpens(r)
	if err != nil {
		if !refuseWhatCouldNotBeRead(w, err) {
			denyAuthorization(w, err.Error())
		}
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[event-hub] WebSocket upgrade failed: %v", err)
		return
	}

	client := &wsClient{
		conn:  conn,
		send:  make(chan AgentEvent, 32),
		ask:   make(chan struct{}, 1),
		ended: func() error { return s.mayStillListen(who) },
	}

	s.EventHub.register <- client

	go client.writePump()
	go client.readPump(s.EventHub)
}

func (c *wsClient) writePump() {
	ticker := time.NewTicker(streamsArePingedEvery.get())
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()

	for {
		select {
		case <-c.ask:
			if c.closedBecauseItsOpenerMayNot() {
				return
			}

		case event, ok := <-c.send:
			if ok && c.closedBecauseItsOpenerMayNot() {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteJSON(event); err != nil {
				return
			}

		case <-ticker.C:
			if c.closedBecauseItsOpenerMayNot() {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// closedBecauseItsOpenerMayNot tells the other end the stream is over when
// whoever opened it may no longer listen, and reports whether it did. The
// reason is logged here and not sent.
func (c *wsClient) closedBecauseItsOpenerMayNot() bool {
	why := c.ended()
	if why == nil {
		return false
	}
	log.Printf("[event-hub] Stream closed: %v", why)
	_ = c.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation,
		"the authorisation this stream was opened under has ended"), time.Now().Add(time.Second))
	return true
}

func (c *wsClient) readPump(hub *EventHub) {
	defer func() {
		hub.unregister <- c
		c.conn.Close()
	}()

	c.conn.SetReadLimit(512)
	c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
	}
}
