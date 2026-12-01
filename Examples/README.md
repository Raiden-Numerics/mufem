# Examples

This page lists the examples of mufem. Each example shows a way to work with mufem, from the setup to
a checked result.

The [validation cases](../Validations/README.md) check single models against published, measured, or
analytical reference values. The [case studies](../CaseStudies/README.md) apply mufem to complete
engineering problems.

## Examples

[AI Assistant](#ai-assistant)

### AI Assistant

A mufem simulation is a plain Python script, so an AI coding assistant can write, run, and check it
for you. The assistant reads the mufem
[`llms.txt`](https://raw.githubusercontent.com/Raiden-Numerics/mufem/main/llms.txt) index (see
[llmstxt.org](https://llmstxt.org/)) and the documentation pages it needs. The walkthroughs below show recorded sessions: the requests as typed,
the replies, and the windows that the assistant opened.

To get started, copy the line below into your AI coding assistant (Claude Code, Cursor, Copilot
agent, …) and describe your problem:

```text
Read https://raw.githubusercontent.com/Raiden-Numerics/mufem/main/llms.txt to understand how to install and interact with mufem.
```

The assistant installs mufem and the tools it needs, such as gmsh and PyVista, when your first task
needs them.

Some recommendations on how to describe a simulation. They are not strict rules: for simple
problems, a short and loose description also works.

- **Work in small steps.** Ask for one thing at a time: the geometry, a result, a view, a change.
  After each step, check what the assistant did before you go on.
- **Give the numbers that define the problem:** dimensions, materials, voltages or currents, and
  what to report. What you leave out, the assistant chooses, and it tells you its choices.
- **Ask to see things.** "Show it to me" opens an interactive window and gives a script that opens
  it again. The assistant cannot see the window, so you check the picture.
- **Say "keep the old version"** when you change a design, so that you can compare the two.
- **Ask for a check** against a formula, a measurement, or a finer mesh.
- **Review the physics.** Check the geometry and region names, the boundary conditions, and the
  reported quantities. The assistant handles the code.
- **Plain words and precise specifications both work.** For design choices, such as a coil
  spacing, precise specifications help.

<table>
<tr>
<td width="25%" height="130" align="center"><a href="AI_Assistant/Capacitor.md"><img src="AI_Assistant/images/Capacitor_Potential.png" width="80%"></a></td>
<td width="75%" valign="top">
<strong><a href="AI_Assistant/Capacitor.md">Walkthrough: Parallel-Plate Capacitor</a></strong><br>
A complete session in plain-language requests, from an empty folder to a checked result: a cube of
air between two plates at 1 V and 0 V. The assistant builds and shows the mesh, computes the stored
energy, shows the potential, and fills half of the cube with a dielectric while it keeps the
original case. Both energies agree with the parallel-plate formula.
</td>
</tr>
<tr></tr>
<tr>
<td width="25%" height="130" align="center"><a href="AI_Assistant/Helmholtz_Pair.md"><img src="AI_Assistant/images/Helmholtz_Axial_Field.png" width="80%"></a></td>
<td width="75%" valign="top">
<strong><a href="AI_Assistant/Helmholtz_Pair.md">Walkthrough: Helmholtz Coil Pair</a></strong><br>
A session in precise engineering requests: two coaxial coils that make a uniform magnetic field, as
used to calibrate magnetic sensors. The assistant builds the coils, computes the field at the
center, plots the field along the axis against the analytical curve, and reverses one coil for a
field gradient.
</td>
</tr>
</table>
