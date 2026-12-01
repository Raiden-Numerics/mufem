# AI assistant walkthrough: a parallel-plate capacitor

This walkthrough shows a complete session with an AI coding assistant, from an
empty folder to a checked result. The user writes short, plain-language
requests and does not write any code. The case is a parallel-plate capacitor:
a 10 cm cube of air between two plates at 1 V and 0 V.

The session was recorded with Claude Code (model Claude Sonnet) and mufem
0.9.1. The requests are shown as typed; only the address of `llms.txt` is the
public one. The replies of the assistant are shortened, and the figures are
screenshots of the windows that the assistant opened. Other assistants work in
the same way.

## 1. Point the assistant to mufem

```text
Read https://raw.githubusercontent.com/Raiden-Numerics/mufem/main/llms.txt to understand how to install and interact with mufem.
```

The assistant reads the
[`llms.txt`](https://raw.githubusercontent.com/Raiden-Numerics/mufem/main/llms.txt)
index and summarizes how to install mufem, how to run a case, and how a mufem
script is built. It does not install anything yet:

> **Install**
> - Create a virtual environment first: `python3 -m venv .venv`.
> - Run `pip install mufem`.
> - That doesn't pull in the extras. Add them with
>   `pip install gmsh pyvista matplotlib`.
>
> If you tell me which simulation you want, I can set up the venv, install
> mufem and build the case.

## 2. Build the geometry and look at it

```text
Make a 10 cm cube I can simulate and show it to me.
```

The assistant creates the virtual environment, installs mufem with gmsh,
PyVista and matplotlib, and writes two scripts: `make_cube.py` builds the
mesh in gmsh, and `show_mesh.py` opens it in a Gmsh window. You can rotate and
zoom the view, and the window stays open until you close it:

<figure>
  <img src="images/Capacitor_Mesh.png" alt="Gmsh window with the meshed 10 cm cube, seen from an oblique angle." width="60%">
</figure>

> - **Geometry:** the cube is 0.1 m on each side, from (0,0,0) to
>   (0.1,0.1,0.1).
> - **Mesh:** 2104 nodes and 1687 elements, with a maximum element size of
>   2 cm.
> - **Region names:** the volume is `Cube` and the six faces together are
>   `Outer`. In a mufem script, use `"Cube" @ mufem.Vol` and
>   `"Outer" @ mufem.Bnd`.
>
> Tell me which physics you want (electrostatics, thermal or solid mechanics)
> and I'll write the case.

## 3. Apply the voltage and get the stored energy

```text
Put 1 volt on one side and 0 on the opposite side, air inside. How much energy is stored?
```

The assistant gives the two opposite faces their own names, writes the case
script, runs it and compares the result with the parallel-plate formula:

> The cube stores **4.427 × 10⁻¹³ J** (0.44 pJ) with 1 V across it.
>
> This matches the analytic parallel-plate result,
> ε₀·A·V²/(2d) = 4.427 × 10⁻¹³ J. The two agree to about 14 digits. The field
> is uniform, so the order-2 solution is exact. The cube's capacitance works
> out to about 0.885 pF.
>
> - **Faces:** I remeshed with three named face groups: `Left` (x = 0),
>   `Right` (x = 0.1 m) and `Sides`.
> - **Conditions:** `Right` is set to 1 V and `Left` to 0 V. The four `Sides`
>   faces have no condition, so the field doesn't leave through them.

<details>
<summary>The case script <code>case.py</code></summary>

```python
import mufem
from mufem.electromagnetics.electrostatics import (
    ElectrostaticsModel, ElectrostaticMaterial, ElectricPotentialCondition)

sim = mufem.Simulation.New("cube", "cube.msh", verbosity_level=mufem.Verbosity.WARNING)
model = ElectrostaticsModel(order=2)
model.add_material(ElectrostaticMaterial("Air", "Cube" @ mufem.Vol))  # vacuum permittivity
model.add_condition(ElectricPotentialCondition("V1", "Right" @ mufem.Bnd, 1.0))
model.add_condition(ElectricPotentialCondition("V0", "Left" @ mufem.Bnd, 0.0))
sim.get_model_manager().add_model(model)
sim.set_runner(mufem.SteadyRunner(total_iterations=1))

energy = mufem.VolumeIntegralReport("Energy", "Cube" @ mufem.Vol, "Electric Energy Density")
sim.get_report_manager().add_report(energy)
sim.get_field_exporter().add_field_output("Electric Potential")
sim.run()
sim.get_field_exporter().save()
W = energy.evaluate()
print("Stored energy [J]:", W)
print("Analytic eps0*A*V^2/(2d) [J]:", 8.8541878128e-12*0.01*1/(2*0.1))
```

The end of the solver output in `logs/case.log`:

```text
Iteration │  Electrostatics │
        1 │    8.522525e-01 │
Stored energy [J]: 4.427093906400008e-13
Analytic eps0*A*V^2/(2d) [J]: 4.4270939064000006e-13
```

The field export in this script came with the next request, when the
assistant needed the potential for the plot.
</details>

## 4. Look at the potential

```text
Show me the voltage in the cube.
```

The assistant exports the potential, writes `show_potential.py` and opens a
PyVista window:

<figure>
  <img src="images/Capacitor_Potential.png" alt="PyVista window with half of the cube colored by the electric potential, from 0 V at one face to 1 V at the opposite face, and the outline of the full cube." width="70%">
</figure>

> The potential is open in an interactive PyVista window. The cube is cut in
> half at y = 0.05 m so you see inside, with the outline drawn around the full
> cube. The color bar is titled "Electric Potential [V]".
>
> The potential goes from 0 V on the left face (x = 0) to 1 V on the right
> face (x = 0.1 m). It varies linearly in between, with flat bands of constant
> color, which is what a uniform field between two plates should look like.
>
> To reopen the window, run `python show_potential.py` from the venv. It reads
> the saved output, so it doesn't re-solve.

<details>
<summary>The window script <code>show_potential.py</code></summary>

```python
import pyvista as pv

mesh = pv.read("VisualizationOutput/field_1/field_1.pvd").combine()
cut = mesh.clip(normal="y")  # cut through the center, keep y >= 0.05
pl = pv.Plotter()
pl.add_mesh(cut, scalars="Electric Potential", cmap="viridis",
            scalar_bar_args={"title": "Electric Potential [V]"})
pl.add_mesh(mesh.outline(), color="black")
pl.add_axes()
pl.show()
```
</details>

## 5. Change the design and keep the original

```text
Now fill the half near the 0 V side with a material that has permittivity 4, but keep the old version. What happens to the energy?
```

The assistant builds a second mesh with two volumes, `Dielectric` and `Air`,
and a second case script. The original files stay unchanged:

> I took "permittivity 4" to mean relative permittivity εr = 4.
>
> The stored energy rises to **7.083 × 10⁻¹³ J**, which is 1.6 times the
> original 4.427 × 10⁻¹³ J.
>
> - **Setup:** the dielectric fills x = 0 to 0.05 m, next to the 0 V face.
>   Air fills the other half, next to the 1 V face.
> - **Capacitance:** the two halves act like capacitors in series, so
>   C = ε₀A/(0.05) × 4/5, about 1.417 pF. The original cube was 0.885 pF, so
>   the dielectric raises it by 1.6 times.
> - **Energy:** the voltage is fixed at 1 V, so W = ½CV² rises by the same
>   factor. The simulation matches the series-capacitor formula to about 14
>   digits.
>
> The original case is untouched. The new files are alongside it:
> `make_cube_dielectric.py`, `case_dielectric.py`, `cube_dielectric.msh`.

<details>
<summary>The materials in <code>case_dielectric.py</code></summary>

```python
model.add_material(ElectrostaticMaterial("Dielectric", "Dielectric" @ mufem.Vol, ElectricPermittivityMethodRelativeConstant(4.0)))
model.add_material(ElectrostaticMaterial("Air", "Air" @ mufem.Vol))
model.add_condition(ElectricPotentialCondition("V1", "Right" @ mufem.Bnd, 1.0))
model.add_condition(ElectricPotentialCondition("V0", "Left" @ mufem.Bnd, 0.0))
```

The end of the solver output in `logs/case_dielectric.log`:

```text
Stored energy [J]: 7.083350250240003e-13
Analytic series capacitors [J]: 7.083350250240001e-13
```
</details>

## What the session shows

- Five short requests took the case from an empty folder to two checked
  designs. The requests give the size, the voltages and the permittivity. The
  assistant chose the rest, such as the element size, the face names and the
  meaning of "permittivity 4", and said so.
- An exact formula exists for this case, and the assistant compared the energy
  with it in both designs without being asked.

For general advice on working with an AI assistant, refer to the
[Examples](../README.md#ai-assistant) page.
