# AI assistant walkthrough: a Helmholtz coil pair

This walkthrough shows a complete session with an AI coding assistant for a
Helmholtz coil pair: two coaxial coils that make a uniform magnetic field
between them, as used to calibrate magnetic sensors. Unlike the
[capacitor walkthrough](../AI_Assistant_Capacitor/README.md), the requests here are precise
engineering specifications: dimensions, region names, the boundary condition
and the quantities to compare.

The session was recorded with Claude Code (model Claude Sonnet).
The requests are shown as typed; only the address of `llms.txt` is the
public one. The replies of the assistant are shortened, and the figures are
screenshots of the windows that the assistant opened.

## 1. Point the assistant to mufem

```text
Read https://raiden-numerics.github.io/mufem/llms.txt to understand how to install and interact with mufem.
```

The assistant reads the
[`llms.txt`](https://raiden-numerics.github.io/mufem/llms.txt)
index, summarizes how to install and use mufem, and asks what to simulate:

> What would you like to simulate? I can set up the virtual environment and
> install mufem in `/home/user/session` first if you want.

## 2. Build the coils and look at the mesh

```text
gmsh: Helmholtz pair, two rings R_i = 45 mm, R_o = 55 mm, h = 10 mm, axis z, centers at z = ±25 mm, air sphere R = 300 mm. Groups "CoilBottom", "CoilTop", "Air", "Outer" → helmholtz.msh. Show the mesh.
```

The assistant writes `make_mesh.py` and opens the mesh in a Gmsh window. It
hides the air, so that the two rings are visible:

<figure>
  <img src="images/Helmholtz_Mesh.png" alt="Gmsh window with the meshed two rings of the Helmholtz pair, one above the other, in two colors." width="60%">
</figure>

> - The air is a sphere of R = 300 mm with the two rings fragmented out of it,
>   so the meshes match at the coil surfaces.
> - The mesh is second-order, with a size of about 4 mm near the coils and up
>   to 40 mm farther out. It has 115,267 nodes and 87,644 elements.
> - **View:** `Air` and `Outer` are hidden, so you see only the two rings, each
>   in its own color.

The rings are curved, so the assistant writes a second-order mesh
(`setOrder(2)` and `optimize("HighOrder")` in gmsh).

## 3. Solve and compare the center field with the formula

```text
Magnetostatics: stranded coils, N = 100, I = 1 A each, both counterclockwise about +z, n·B = 0 on Outer. B at the center vs the superposed thick-coil formula. Export B. Run, show the solver log.
```

The assistant sets up the Time-Domain Magnetic model with a steady runner,
which solves magnetostatics, and two closed stranded coils. It also writes the
formula for comparison:

> The run finished and B at the center agrees with the thick-coil formula to
> −0.65%. Both coils drive B_z in the +z direction, as expected for
> counterclockwise current about +z.
>
> | Quantity | Value |
> |---|---|
> | mufem B at the origin | (8.3e-10, 3.7e-09, 1.78548e-03) T |
> | Thick-coil superposition B_z | 1.79720e-03 T |
> | Thin-loop B_z (R = 50 mm, for reference) | 1.79835e-03 T |
> | FEM vs thick-coil | −0.65% |
>
> **Possible causes of the 0.65% difference:** I haven't tested these.
> - The mesh is coarse at about 4 mm.
> - The sphere is truncated at R = 300 mm with n·B = 0.

<details>
<summary>The model and coil setup in <code>case.py</code> (excerpt)</summary>

```python
sim = mufem.Simulation.New("Helmholtz", "helmholtz.msh")
sim.set_runner(mufem.SteadyRunner(total_iterations=1))

mag = TimeDomainMagneticModel(order=2)
sim.get_model_manager().add_model(mag)
mag.add_materials(
    [
        TimeDomainMagneticGeneralMaterial("Air", "Air" @ Vol),
        TimeDomainMagneticGeneralMaterial(
            "Coils", ["CoilBottom", "CoilTop"] @ Vol, has_eddy_currents=False
        ),
    ]
)
# n.B = 0 on Outer
mag.add_condition(TangentialMagneticFluxBoundaryCondition("Outer", "Outer" @ Bnd))

coils = ExcitationCoilModel()
sim.get_model_manager().add_model(coils)
Rm = 0.5 * (Ri + Ro)
for name, z in (("CoilBottom", -zc), ("CoilTop", zc)):
    coils.add_coil_specification(
        CoilSpecification(
            name=name,
            marker=name @ Vol,
            # point inside the ring on +x; direction +y => counterclockwise about +z
            topology=CoilTopologyClosed(x=Rm, y=0, z=z, dx=0, dy=1, dz=0),
            type=CoilTypeStranded(number_of_turns=N),
            excitation=CoilExcitationCurrent(current=I),
        )
    )
```

The part of the solver output that the assistant showed:

```text
Mesh: Elements(85844) Vertices(14262) Edges(101005) Faces(172588) Order(2) Conforming
CurrentVectorPotential (CoilBottom): fixed loop of 14 edges, current through the cut 1.000000000000 A.
CurrentVectorPotential (CoilTop):    fixed loop of 14 edges, current through the cut 1.000000000000 A.
Iteration │ Time-Domain Magnetic
        1 │ 1.000000e+00
Simulation done. Total runtime: 0d:00h:00m:14s
```
</details>

## 4. Plot the field and find the uniform region

```text
Bz(z) on the axis, z ∈ [-60, 60] mm, with the analytical curve; |B| on a plane through the axis. Length of the ±1 % uniformity region.
```

The assistant adds a line probe along the axis, runs the case again and opens
two windows. The first is a matplotlib plot of B_z along the axis, with the
formula and the ±1 % band:

<figure>
  <img src="images/Helmholtz_Axial_Field.png" alt="Plot of B_z on the axis from z = -60 mm to 60 mm: the mufem points follow the analytical curve, with a flat top between about -15 mm and 15 mm." width="70%">
</figure>

The second is a PyVista window with |B| on the plane y = 0, on a logarithmic
color scale:

<figure>
  <img src="images/Helmholtz_Field_Plane.png" alt="PyVista window with the magnitude of B on a plane through the axis: the field is strongest at the four coil cross-sections and nearly uniform between the coils." width="70%">
</figure>

> **Length of the ±1% region** (B_z within 1% of its value at z = 0)
>
> | | z range | Length |
> |---|---|---|
> | Analytical | −15.57 to +15.57 mm | 31.15 mm |
> | mufem | −15.29 to +15.57 mm | 30.86 mm |
>
> The small asymmetry in the FEM numbers (0.3 mm) comes from the mesh, not
> from the physics. The region is about 31 mm, roughly 0.6 of the 50 mm coil
> spacing.

## 5. Reverse one coil for a field gradient

```text
New files, base case untouched: reverse I in CoilTop. dBz/dz at the center vs analytical.
```

With opposite currents, the pair becomes an anti-Helmholtz pair, which makes a
field gradient instead of a uniform field. The assistant copies the case to
`case_reversed.py` with −1 A in `CoilTop` and leaves `case.py` and its results
unchanged:

> Reversing the current in `CoilTop` gives dBz/dz at the center of
> −0.0431 T/m from mufem, against −0.0430 T/m analytically, a 0.13%
> difference.
>
> | Quantity | Value |
> |---|---|
> | dBz/dz, mufem (cubic fit over \|z\| ≤ 5 mm) | −0.04307 T/m |
> | dBz/dz, mufem (central difference, ±0.5 mm) | −0.04303 T/m |
> | dBz/dz, analytical thick coils | −0.04302 T/m |
> | Bz(0), mufem | 3.2e-08 T (zero by symmetry) |
>
> **Sign:** the gradient is negative, as expected. At z > 0 you are closer to
> the reversed top coil, so B_z turns more negative.

## 6. Explore the results in ParaView through an MCP server

Through an MCP server such as the
[ParaView MCP plugin](https://github.com/failed33/paraview-mcp), the assistant
can work in a ParaView window that is already open. You and the assistant share
the window: it sets up the views and measurements that you ask for in plain
words, and you can take over with the mouse at any time. Below is a
typical session with some example requests.

```text
ParaView: open results/, show both coils and the B field lines, colored by |B|.
```

<figure>
  <img src="images/Helmholtz_ParaView_Field_Lines.png" alt="ParaView view of the two coils with closed magnetic field lines: straight and parallel between the coils, looping around each coil cross-section and closing far outside, colored by the magnitude of B on a logarithmic scale." width="80%">
</figure>

> - The two coils are loaded from `field_1` and `field_2`, the air from
>   `field_3`.
> - The field lines start on a line along x through the center. I trace them
>   through the air and the coils together; with the air alone, lines stop
>   where they enter a coil.
> - |B| uses a logarithmic scale from 1e-5 to 3.5e-3 T, so that the weak field
>   far out is visible as well.

```text
Show the volume where B is within 1 % of B at the center, cut in half by y = 0. How big is it?
```

<figure>
  <img src="images/Helmholtz_ParaView_Uniform_Volume.png" alt="ParaView view of the back halves of the two coils and, between them, the region where B deviates less than 1 % from the center value, cut at y = 0; the cut face is colored by the deviation from 0 at the center to 0.01 at the edge." width="80%">
</figure>

> I took the relative deviation |B − B0| / |B0|, with B0 = 1.78548e-03 T at
> the center, and drew the surface where it is 1 %. The cut face is colored by
> the deviation.
>
> | | Extent |
> |---|---|
> | Diameter (x and y) | 38 mm (±19 mm) |
> | Height on the axis | 31 mm (−15.4 to +15.5 mm) |
> | Height, largest | 32.5 mm (±16.2 mm, off the axis) |
> | Volume | 27.3 cm³ |
>
> The height on the axis agrees with the 31 mm from section 4. The region is
> wider than it is tall, and slightly taller off the axis than on it.

```text
Split the window: plot Bz on the axis and on the x line at z = 0 next to the 3D view.
```

<figure>
  <img src="images/Helmholtz_ParaView_Line_Plots.png" alt="ParaView window split in two: on the left the coils with the axis line in blue and the x line at z = 0 in orange; on the right a chart of B_z along both lines from -60 to 60 mm, both flat at about 1.785 mT in the middle, the x line curve flat over a wider range and dropping to nearly zero at 60 mm." width="80%">
</figure>

> Both curves start from the same 1.785 mT at the center. B_z stays within 1 %
> over about 31 mm on the axis and about 38 mm on the x line, so the field is
> uniform over a wider range in the radial direction. At x = ±60 mm, just
> outside the coils, B_z drops to 0.1 mT; at z = ±60 mm on the axis it is
> still 0.84 mT.

## What the session shows

- The requests name everything that defines the case, so the assistant made
  few choices of its own: the mesh size and the excitation point of the coils.
- The assistant compared every result with a formula, as the requests asked:
  the center field within 0.65 %, the uniform region within 0.3 mm, and the
  gradient within 0.13 %. It also named possible causes of the 0.65 %
  difference and said that it had not tested them.
- With an MCP server for ParaView, the same conversation continues in the
  ParaView window: the assistant built the views, measured the uniform region
  in 3D and checked it against the result of section 4.

More walkthroughs are on the [Examples](../README.md#ai-assistant) page.
