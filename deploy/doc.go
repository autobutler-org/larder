// Package deploy holds what larder is deployed with: the image, the Helm
// chart, the systemd unit, and the dashboards and alerts. It has no code of its
// own. Its tests install those files as docs/ says and pull through the result.
package deploy
