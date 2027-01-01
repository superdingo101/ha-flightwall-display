# Using Home Assistant states in messages

You can use Home Assistant templates in an automation or script to insert an entity's current state. The action receives the rendered text: it does not subscribe to the entity or automatically update the display.

## Garage door example

In Home Assistant, create an automation in YAML mode and replace the example entity ID and device ID with your own. Find the FlightWall device ID by selecting the device in the action editor and switching to YAML mode.

```yaml
alias: FlightWall garage status
triggers:
  - trigger: state
    entity_id: cover.garage_door
conditions:
  - condition: template
    value_template: "{{ states('cover.garage_door') in ['open', 'closed'] }}"
actions:
  - action: flightwall_display.show_message
    data:
      device_id: YOUR_FLIGHTWALL_DEVICE_ID
      line1: Garage door
      line2: "{{ states('cover.garage_door') }}"
      duration: 30
mode: restart
```

When the cover state changes to `open` or `closed`, the automation sends a new message. Other values, including `unknown` and `unavailable`, are ignored. This example does not control the door.

Use a nonblank first line of 1–20 ASCII letters, digits and spaces; the optional second line may be omitted, empty, or nonblank with up to 20 characters. Duration is 10–3600 seconds (default 60). Lowercase is converted to uppercase. Entity values can include punctuation, units, unsupported Unicode or long text: map or format those values before sending them rather than assuming arbitrary states will fit. The bridge does not confirm physical rendering.

## Verify a new template if needed

The owner physically verified an HA toggle helper displaying ON, OFF and ON on v0.1.0, followed by expiry and return to flights. This establishes that example, not all possible templates. For new configurations, use the following optional check.

On a disposable or deliberately selected Home Assistant test instance, create a test helper whose state can be changed safely. Use an automation modeled on the example above, mapping the helper's possible values to short alphabetic text. Trigger each state and verify the physical display changes; then check clear or expiry returns to normal flight display. Do not operate a real garage door merely to test display integration.

The automated suite exercises an HA template through the action and a simulated device poll. Physical entity-to-display behavior depends on your gateway and hardware.

## Optional message heading

With a compatible bridge, add `headline: HOME STATUS` to a `show_message` action to replace the default `HOME ASSISTANT` heading for that message. The heading accepts 1–14 ASCII letters, digits and spaces and must not be all spaces; lowercase is converted to uppercase. Choose a heading that makes it clear the content is a Home Assistant message. Omitting it keeps the existing default. Older bridges continue to work with actions that omit this field, but reject the custom heading until upgraded. Heading placement and clipping depend on the selected display layout; verify it on your device.
