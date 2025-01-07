# Examples

This page lists the examples of mufem. Each example shows a way to work with mufem, from the setup
to a checked result.

## Getting Started

<table>
<tr>
<td valign="top">
<strong><a href="Quick_Start_Charged_Cube/README.md">Quick Start: Charged Cube</a></strong><br>
The electrostatic field in a 10 cm cube of air with 1 V across it, in two short scripts: one builds
and meshes the cube with gmsh, the other solves it and prints the stored energy, which agrees with
the formula for a uniform field. The introduction video in the main README walks through it.
</td>
</tr>
</table>

## AI Assistant

A mufem simulation is a plain Python script, so an AI coding assistant can write, run, and check it
for you.

<table>
<tr>
<td width="25%" height="130" align="center"><a href="AI_Assistant_Capacitor/README.md"><img src="AI_Assistant_Capacitor/images/Capacitor_Potential.png" width="80%"></a></td>
<td width="75%" valign="top">
<strong><a href="AI_Assistant_Capacitor/README.md">Walkthrough: Parallel-Plate Capacitor</a></strong><br>
A complete session in plain-language requests, from an empty folder to a checked result: a cube of
air between two plates at 1 V and 0 V. The assistant builds and shows the mesh, computes the stored
energy, shows the potential, and fills half of the cube with a dielectric while it keeps the
original case. Both energies agree with the parallel-plate formula.
</td>
</tr>
<tr></tr>
<tr>
<td width="25%" height="130" align="center"><a href="AI_Assistant_Helmholtz_Pair/README.md"><img src="AI_Assistant_Helmholtz_Pair/images/Helmholtz_Axial_Field.png" width="80%"></a></td>
<td width="75%" valign="top">
<strong><a href="AI_Assistant_Helmholtz_Pair/README.md">Walkthrough: Helmholtz Coil Pair</a></strong><br>
A session in precise engineering requests: two coaxial coils that make a uniform magnetic field, as
used to calibrate magnetic sensors. The assistant builds the coils, computes the field at the
center, plots the field along the axis against the analytical curve, and reverses one coil for a
field gradient.
</td>
</tr>
</table>
